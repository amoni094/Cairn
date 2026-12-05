package com.privacymesh.core.network

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.NaclBridge
import com.privacymesh.core.crypto.ReplayCache
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.messaging.LxmfSealedEnvelope
import com.privacymesh.core.routing.LoopProbeDispatcher
import com.privacymesh.core.routing.LoopProbeTracker
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.constantTimeEquals
import com.privacymesh.core.util.wipe
import kotlinx.coroutines.delay

/**
 * Local TUN/mesh ingest. Declared in :core so [InboundPacketHandler] does not
 * depend on :tunnelCore (that module already depends on :core).
 * [com.privacymesh.tunnel.MeshTunnelEngine] implements this.
 */
fun interface MeshLocalDelivery {
    suspend fun ingestFromMesh(raw: ByteArray)
}

/**
 * Inbound mix pipeline. Failures (bad MAC, replay, low-order point) are
 * dropped silently — never propagated as errors that would leak timing.
 *
 * Order: replay tag from DH only → [ReplayCache.seen] → [SphinxLayer.processHop]
 * → [ReplayCache.checkAndRemember] on success (losers of the race drop) → forward.
 *
 * After peel: dest == self delivers inner locally (TUN frames, LXMF, or loop-probe ACKs).
 * [SphinxLayer.PeeledHop.isExit] (dest-MAC match) is the exit mix and forwards the
 * inner plaintext (TUN/LXMF), never a re-encoded Sphinx packet. Relays forward the onion.
 *
 * Exit-mix delivery is a [SphinxLayer.PAYLOAD_LEN]-byte inner, not a
 * [SphinxLayer.WIRE_LEN]-byte onion. Relays forward encode(peeled.packet),
 * which includes the next hop's payload tag at INNER_LEN. [handle] demuxes
 * non-[SphinxLayer.WIRE_LEN] buffers as forwarded inner before [SphinxLayer.decode].
 *
 * Peel DH uses [NaclBridge.curve25519DH] inside [SphinxLayer] when libsodium is loaded.
 */
@Singleton
class InboundPacketHandler(
    private val sphinx: SphinxLayer,
    private val replay: ReplayCache,
    private val keys: KeyManager,
    private val reticulum: ReticulumBridge,
    private val nacl: NaclBridge,
    private val loopProbes: LoopProbeTracker,
    initialEngine: MeshLocalDelivery? = null,
) {
    @Volatile
    private var engine: MeshLocalDelivery? = initialEngine

    @Volatile
    private var loggedSoftwarePeel = false

    @Inject constructor(
        sphinx: SphinxLayer,
        replay: ReplayCache,
        keys: KeyManager,
        reticulum: ReticulumBridge,
        nacl: NaclBridge,
        loopProbes: LoopProbeTracker,
    ) : this(sphinx, replay, keys, reticulum, nacl, loopProbes, null)

    init {
        if (!nacl.isAvailable && !loggedSoftwarePeel) {
            loggedSoftwarePeel = true
            SecureLog.w(TAG, "libsodium unavailable; Sphinx peel uses variable-time software X25519")
        }
    }

    /** Bind the live TUN engine after VpnService / desktop tunnel start. */
    fun bindEngine(delivery: MeshLocalDelivery) {
        engine = delivery
    }

    /** Drop the TUN engine on teardown so local delivery becomes a no-op. */
    fun unbindEngine() {
        engine = null
    }

    suspend fun handle(raw: ByteArray) {
        val onion = SphinxLayer.extractSphinx(raw)
        if (onion == null) {
            deliverInner(raw)
            return
        }
        val packet = sphinx.decode(onion) ?: return
        val priv = when (val r = keys.mixX25519Private()) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return
        }
        try {
            val tag = sphinx.replayTag(priv, packet.alpha) ?: return
            try {
                val epoch = epochDay()
                if (replay.seen(tag, epoch)) return
                when (val peeled = sphinx.processHop(priv, packet)) {
                    is AppResult.Failure -> return
                    is AppResult.Success -> {
                        if (replay.checkAndRemember(tag, epoch)) return
                        val delayMs = RoutingProfile.MAX_PRIVACY.delayMsForBucket(peeled.value.delayBucket)
                        if (delayMs > 0L) delay(delayMs)
                        val us = keys.meshId().getOrNull()
                        try {
                            val dest = peeled.value.nextDestination
                            val inner = peeled.value.packet.payload
                            if (us != null && dest.constantTimeEquals(us)) {
                                deliverInner(inner)
                            } else if (peeled.value.isExit) {
                                reticulum.send(dest, inner)
                            } else {
                                reticulum.send(dest, sphinx.encode(peeled.value.packet))
                            }
                        } finally {
                            us?.wipe()
                        }
                    }
                }
            } finally {
                tag.fill(0)
            }
        } finally {
            priv.wipe()
        }
    }

    /**
     * Exit-mix forwarded inner (not an onion layer): TUN frame, LXMF envelope,
     * or loop-probe ACK. Unknown prefixes are dropped at DEBUG.
     */
    internal suspend fun deliverInner(payload: ByteArray) {
        if (isCover(payload)) return
        if (payload.size >= LoopProbeDispatcher.NONCE_LEN) {
            val nonceEnd = LoopProbeDispatcher.NONCE_OFFSET + LoopProbeDispatcher.NONCE_LEN
            val nonce = payload.copyOfRange(LoopProbeDispatcher.NONCE_OFFSET, nonceEnd)
            if (loopProbes.hasPendingNonce(nonce)) {
                loopProbes.recordAck(payload)
                return
            }
        }
        if (payload.size >= TUNNEL_FRAME_MAGIC_LEN &&
            payload[0] == TUNNEL_FRAME_MAGIC_0 &&
            payload[1] == TUNNEL_FRAME_MAGIC_1
        ) {
            engine?.ingestFromMesh(payload)
            return
        }
        if (payload.isNotEmpty() &&
            (payload[0] == LxmfSealedEnvelope.VERSION_V1 || payload[0] == LxmfSealedEnvelope.VERSION_V2)
        ) {
            when (val decoded = LxmfSealedEnvelope().decode(payload)) {
                is AppResult.Success -> SecureLog.d(TAG) { "lxmf inner accepted" }
                is AppResult.Failure -> SecureLog.d(TAG) { "lxmf inner dropped: ${decoded.message}" }
            }
            return
        }
        SecureLog.d(TAG) { "dropping non-onion inner size=${payload.size}" }
    }

    private fun epochDay(): Long = System.currentTimeMillis() / 86_400_000L

    companion object {
        const val TAG = "InboundPacketHandler"
        /** Must match [com.privacymesh.tunnel.MeshTunnelFrame] magic 0xC0DE. */
        const val TUNNEL_FRAME_MAGIC_LEN: Int = 2
        val TUNNEL_FRAME_MAGIC_0: Byte = 0xC0.toByte()
        val TUNNEL_FRAME_MAGIC_1: Byte = 0xDE.toByte()
        /** Cover-traffic inner prefix 0xDEAD — dropped with no log. */
        val COVER_MAGIC_0: Byte = 0xDE.toByte()
        val COVER_MAGIC_1: Byte = 0xAD.toByte()

        fun isCover(payload: ByteArray): Boolean =
            payload.size >= 2 && payload[0] == COVER_MAGIC_0 && payload[1] == COVER_MAGIC_1

        /** True for Sphinx wire or a forwarded inner that [handle] can ingest. */
        fun isOnionOrInner(raw: ByteArray): Boolean {
            if (SphinxLayer.extractSphinx(raw) != null) return true
            if (raw.size == SphinxLayer.PAYLOAD_LEN) return true
            if (isCover(raw)) return true
            if (raw.size >= TUNNEL_FRAME_MAGIC_LEN &&
                raw[0] == TUNNEL_FRAME_MAGIC_0 &&
                raw[1] == TUNNEL_FRAME_MAGIC_1
            ) {
                return true
            }
            if (raw.isNotEmpty() &&
                (raw[0] == LxmfSealedEnvelope.VERSION_V1 || raw[0] == LxmfSealedEnvelope.VERSION_V2)
            ) {
                return true
            }
            return false
        }
    }
}
