package com.privacymesh.core.messaging

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.BearerManager
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.routing.LoopProbeTracker
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.wipe

/**
 * Shared MAX_PRIVACY Sphinx wrap + first-hop send for Android VPN and desktop TUN.
 * Hop remap: hop[i] forwards to hop[i+1]; last hop forwards to [lastDest] (own mesh id).
 */
object SphinxEgress {
    const val TAG = "SphinxEgress"

    fun remapHops(
        hops: List<SphinxLayer.MixHop>,
        lastDest: ByteArray,
    ): List<SphinxLayer.MixHop> {
        val dests = DraftQueue.sphinxHopDestinations(hops.map { it.destinationHash }, lastDest)
        return hops.mapIndexed { i, hop -> hop.copy(destinationHash = dests[i]) }
    }

    suspend fun wrapAndSend(
        frame: ByteArray,
        sphinx: SphinxLayer,
        tracker: MixCapableTracker,
        pathSelector: PathSelector,
        bearers: BearerManager,
        keyManager: KeyManager,
        loopProbes: LoopProbeTracker,
    ) {
        val peers = tracker.mixSet()
        if (peers.isEmpty()) {
            SecureLog.w(TAG, "MAX_PRIVACY: no mix peers; dropping frame")
            return
        }
        val sampled = loopProbes.hasSamples
        val candidates = peers.map { peer ->
            PathSelector.CandidateHop(
                peer = peer,
                inboundBearer = peer.inboundBearer,
                estimatedRttMs = loopProbes.rttP99Ms(peer.meshId),
                loopFailRate = loopProbes.failRate(peer.meshId),
                geographicRegion = peer.jurisdiction ?: UNKNOWN_REGION,
                rfNeighbourhood = peer.rfNeighbourhood,
                inviteLineage = peer.inviteLineage,
                loopMetricsSampled = sampled,
            )
        }
        val path = pathSelector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = candidates,
        )
        if (path is AppResult.Failure) {
            SecureLog.w(TAG, "MAX_PRIVACY: path selection failed; dropping frame: ${path.message}")
            return
        }
        val selectedHops = (path as AppResult.Success).value.hops
        val mapped = selectedHops.map { hop ->
            SphinxLayer.MixHop(
                publicKey = hop.peer.mixPublicKey,
                destinationHash = hop.peer.meshId.copyOf(SphinxLayer.DEST_LEN),
                delayBucket = RoutingProfile.MAX_PRIVACY.sampleDelayBucket(),
            )
        }
        val hops = when {
            mapped.size > SphinxLayer.HOPS -> mapped.take(SphinxLayer.HOPS)
            mapped.size < SphinxLayer.HOPS -> {
                SecureLog.w(TAG, "MAX_PRIVACY: insufficient hops ${mapped.size}; dropping frame")
                return
            }
            else -> mapped
        }
        val ourMeshId = keyManager.meshId().getOrNull() ?: run {
            SecureLog.w(TAG, "MAX_PRIVACY: meshId unavailable; dropping frame")
            return
        }
        try {
            val firstHopDest = hops.first().destinationHash.copyOf(SphinxLayer.DEST_LEN)
            val routedHops = remapHops(hops, ourMeshId)
            when (val pkt = sphinx.wrap(routedHops, frame)) {
                is AppResult.Success -> {
                    val wire = sphinx.encode(pkt.value)
                    bearers.send(firstHopDest, wire)
                }
                is AppResult.Failure -> {
                    SecureLog.w(TAG, "MAX_PRIVACY: sphinx.wrap failed; dropping frame: ${pkt.message}")
                }
            }
        } finally {
            ourMeshId.wipe()
        }
    }

    private const val UNKNOWN_REGION = "UN"
}
