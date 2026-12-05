package com.privacymesh.core.routing

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.messaging.DraftQueue
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.network.ReticulumBridge
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.wipe
import java.security.SecureRandom
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Sends a 3-hop Sphinx loop-to-self probe every [INTERVAL_MS] while MAX_PRIVACY
 * is active. Inner payload is a fixed-size nonce + timestamp + hop mesh ids;
 * local delivery of that payload is the ACK. ACK authenticity is the nonce:
 * only nonces registered at send time are accepted, and RTT is computed from
 * the local [ProbeRecord], never the wire timestamp.
 */
@Singleton
class LoopProbeDispatcher @Inject constructor(
    private val tracker: MixCapableTracker,
    private val pathSelector: PathSelector,
    private val sphinx: SphinxLayer,
    private val reticulum: ReticulumBridge,
    private val keys: KeyManager,
    private val loopProbes: LoopProbeTracker,
    private val preferences: MeshPreferences,
) {
    private val rng = SecureRandom()
    private var timeoutScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    fun stop() {
        timeoutScope.cancel()
        timeoutScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    }

    suspend fun runForever() {
        while (true) {
            delay(INTERVAL_MS)
            runCatching { tick() }.onFailure { SecureLog.w(TAG, "loop probe tick failed") }
        }
    }

    suspend fun tick() {
        loopProbes.expireStale()
        if (preferences.profile() != RoutingProfile.MAX_PRIVACY) return
        val ourMeshId = keys.meshId().getOrNull() ?: return
        try {
            val peers = tracker.mixSet()
            if (peers.size < SphinxLayer.HOPS) return
            val candidates = peers.map { peer ->
                PathSelector.CandidateHop(
                    peer = peer,
                    inboundBearer = peer.inboundBearer,
                    estimatedRttMs = loopProbes.rttP99Ms(peer.meshId),
                    loopFailRate = loopProbes.failRate(peer.meshId),
                    geographicRegion = peer.jurisdiction ?: UNKNOWN_REGION,
                    rfNeighbourhood = peer.rfNeighbourhood,
                    inviteLineage = peer.inviteLineage,
                    loopMetricsSampled = loopProbes.hasSamplesFor(peer.meshId),
                )
            }
            val path = pathSelector.select(
                profile = RoutingProfile.MAX_PRIVACY,
                candidates = candidates,
                destinationMeshId = ourMeshId,
            )
            if (path is AppResult.Failure) return
            val selected = (path as AppResult.Success).value.hops
            if (selected.size < SphinxLayer.HOPS) return
            val hops = selected.take(SphinxLayer.HOPS)
            val encoded = encode(hops.map { it.peer.meshId })
            val mixHops = hops.map { hop ->
                SphinxLayer.MixHop(
                    publicKey = hop.peer.mixPublicKey,
                    destinationHash = hop.peer.meshId.copyOf(SphinxLayer.DEST_LEN),
                    delayBucket = 0,
                )
            }
            val dests = DraftQueue.sphinxHopDestinations(mixHops.map { it.destinationHash }, ourMeshId)
            val routed = mixHops.mapIndexed { i, hop -> hop.copy(destinationHash = dests[i]) }
            val firstHop = hops.first().peer.meshId.copyOf(SphinxLayer.DEST_LEN)
            when (val pkt = sphinx.wrap(routed, encoded.inner)) {
                is AppResult.Failure -> {
                    hops.forEach { recordFail(it.peer.meshId) }
                }
                is AppResult.Success -> {
                    val send = reticulum.send(firstHop, sphinx.encode(pkt.value))
                    if (send is AppResult.Failure) {
                        hops.forEach { recordFail(it.peer.meshId) }
                    } else {
                        val hopIds = hops.map { it.peer.meshId }
                        loopProbes.rememberProbe(encoded.nonce, hopIds)
                        val nonce = encoded.nonce.copyOf()
                        timeoutScope.launch {
                            delay(LoopProbeTracker.ACK_TIMEOUT_MS)
                            loopProbes.expireNonce(nonce)
                        }
                    }
                }
            }
        } finally {
            ourMeshId.wipe()
        }
    }

    private fun recordFail(peerId: ByteArray) {
        loopProbes.record(LoopProbeResult(peerId = peerId.copyOf(), rttMs = 0L, failed = true))
    }

    internal fun encode(hopMeshIds: List<ByteArray>): EncodedProbe {
        val out = ByteArray(HEADER_LEN + SphinxLayer.HOPS * SphinxLayer.DEST_LEN)
        out[0] = MAGIC_0
        out[1] = MAGIC_1
        val nonce = ByteArray(NONCE_LEN)
        rng.nextBytes(nonce)
        nonce.copyInto(out, NONCE_OFFSET)
        writeLongBe(out, TIMESTAMP_OFFSET, System.currentTimeMillis())
        hopMeshIds.take(SphinxLayer.HOPS).forEachIndexed { i, id ->
            id.copyOf(SphinxLayer.DEST_LEN).copyInto(out, HEADER_LEN + i * SphinxLayer.DEST_LEN)
        }
        return EncodedProbe(inner = out, nonce = nonce)
    }

    internal data class EncodedProbe(
        val inner: ByteArray,
        val nonce: ByteArray,
    )

    companion object {
        const val TAG = "LoopProbe"
        const val INTERVAL_MS = 60_000L
        const val UNKNOWN_REGION = "UN"
        val MAGIC_0: Byte = 0x4C
        val MAGIC_1: Byte = 0x50
        const val NONCE_LEN = 16
        const val NONCE_OFFSET = 2
        const val TIMESTAMP_OFFSET = NONCE_OFFSET + NONCE_LEN
        const val HEADER_LEN = TIMESTAMP_OFFSET + 8

        fun isProbe(payload: ByteArray): Boolean =
            payload.size >= HEADER_LEN && payload[0] == MAGIC_0 && payload[1] == MAGIC_1

        /**
         * ACK path used by [com.privacymesh.core.network.InboundPacketHandler].
         * Unknown nonces are dropped; RTT and hop ids come from the pending record.
         */
        fun recordAck(tracker: LoopProbeTracker, payload: ByteArray): Boolean =
            tracker.recordAck(payload)

        internal fun writeLongBe(buf: ByteArray, offset: Int, value: Long) {
            var v = value
            for (i in 7 downTo 0) {
                buf[offset + i] = (v and 0xFF).toByte()
                v = v ushr 8
            }
        }
    }
}
