package com.privacymesh.core.messaging

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.network.ReticulumBridge
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.LoopProbeTracker
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Outbound queue. MAX_PRIVACY messages never flush over a path that failed
 * diversity checks. Drafts persist as STATUS_QUEUED rows.
 *
 * Cap [MAX_QUEUED], 7-day TTL, and [flushQueued] keep the table bounded.
 * Sphinx wrap requires exactly [SphinxLayer.HOPS]; extra hops are truncated,
 * fewer hops fail the draft instead of parking it forever.
 */
@Singleton
class DraftQueue @Inject constructor(
    private val messages: MessageRepository,
    private val conversations: ConversationManager,
    private val envelope: LxmfSealedEnvelope,
    private val sphinx: SphinxLayer,
    private val pathSelector: PathSelector,
    private val reticulum: ReticulumBridge,
    private val keys: KeyManager,
    private val preferences: MeshPreferences,
    private val tracker: MixCapableTracker,
    private val loopProbes: LoopProbeTracker,
) {
    private val mutex = Mutex()

    data class Draft(
        val conversationId: Long,
        val plaintext: ByteArray,
        val profileOverride: RoutingProfile? = null,
    )

    /**
     * Drop queued rows older than [TTL_MS]. Call on daemon boot.
     */
    suspend fun warmup() = withContext(Dispatchers.IO) {
        mutex.withLock {
            messages.deleteOlderThan(System.currentTimeMillis() - TTL_MS)
        }
    }

    /**
     * Re-attempt every STATUS_QUEUED row. Invoked after bearers come up.
     * Snapshot under lock, then send outside so [PathSelector.select] cannot pin the mutex.
     */
    suspend fun flushQueued() = withContext(Dispatchers.IO) {
        val queued = mutex.withLock {
            messages.deleteOlderThan(System.currentTimeMillis() - TTL_MS)
            messages.listQueued()
        }
        for (row in queued) {
            val conversation = conversations.get(row.conversationId) ?: continue
            trySend(row.id, row.routingProfile, row.content, conversation.peerMeshId)
        }
    }

    /**
     * Seal [draft] into a queued outbound row and attempt an immediate send.
     * Returns the message row id on success.
     */
    suspend fun enqueue(draft: Draft): AppResult<Long> = withContext(Dispatchers.IO) {
        val pending = mutex.withLock {
            if (messages.countQueued() >= MAX_QUEUED) {
                messages.deleteOldestQueued()
            }
            val profile = draft.profileOverride ?: preferences.profile()
            val meshId = keys.meshId().getOrNull()
                ?: return@withLock AppResult.Failure("No mesh identity")
            try {
                val conversation = conversations.get(draft.conversationId)
                    ?: return@withLock AppResult.Failure("Conversation not found")
                val peerPublicKey = conversation.peerX25519PublicKey
                    ?: return@withLock AppResult.Failure("Peer X25519 public key unknown; cannot seal envelope")
                when (val sealed = envelope.sealV2(peerPublicKey, draft.plaintext)) {
                    is AppResult.Failure -> sealed
                    is AppResult.Success -> {
                        val wire = envelope.encode(sealed.value)
                        val id = messages.insertOutbound(draft.conversationId, wire, meshId, profile)
                        conversations.touch(draft.conversationId, draft.profileOverride)
                        AppResult.Success(
                            PendingSend(id, profile, wire, conversation.peerMeshId.copyOf()),
                        )
                    }
                }
            } finally {
                meshId.fill(0)
            }
        }
        when (pending) {
            is AppResult.Failure -> pending
            is AppResult.Success -> {
                val send = pending.value
                trySend(send.id, send.profile, send.wire, send.destinationMeshId)
                AppResult.Success(send.id)
            }
        }
    }

    private suspend fun trySend(id: Long, profile: RoutingProfile, wire: ByteArray, destinationMeshId: ByteArray) {
        when (profile) {
            RoutingProfile.MAX_PRIVACY -> sendMaxPrivacy(id, wire, destinationMeshId)
            else -> {
                // BALANCED / INTERNET_DOWN_RELAY: best-effort direct send to actual destination.
                // Marks QUEUED (not SENT) so retry loop can re-attempt if librns is unavailable.
                val destHash = destinationMeshId.copyOf(SphinxLayer.DEST_LEN)
                val sendResult = reticulum.send(destHash, wire)
                val status = if (sendResult is AppResult.Success) {
                    MessageRepository.STATUS_SENT
                } else {
                    SecureLog.w(TAG, "reticulum.send failed on $profile path: ${(sendResult as? AppResult.Failure)?.message}")
                    MessageRepository.STATUS_QUEUED
                }
                messages.mark(id, status)
            }
        }
    }

    private suspend fun sendMaxPrivacy(id: Long, wire: ByteArray, destinationMeshId: ByteArray) {
        val candidates = tracker.mixSet().map { peer ->
            PathSelector.CandidateHop(
                peer = peer,
                inboundBearer = peer.inboundBearer,
                estimatedRttMs = loopProbes.rttP99Ms(peer.meshId),
                loopFailRate = loopProbes.failRate(peer.meshId),
                geographicRegion = peer.jurisdiction ?: UNKNOWN_REGION,
                rfNeighbourhood = peer.rfNeighbourhood,
                inviteLineage = peer.inviteLineage,
                loopMetricsSampled = loopProbes.hasSamples,
            )
        }
        val path = pathSelector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = candidates,
            destinationMeshId = destinationMeshId,
            messageId = id,
        )
        data class Prepared(val routedHops: List<SphinxLayer.MixHop>, val firstHopDest: ByteArray)
        val prepared = mutex.withLock {
            if (messages.listQueued().none { it.id == id }) return@withLock null
            when (path) {
                is AppResult.Failure -> null
                is AppResult.Success -> {
                    val selectedHops = when {
                        path.value.hops.size > SphinxLayer.HOPS -> path.value.hops.take(SphinxLayer.HOPS)
                        path.value.hops.size < SphinxLayer.HOPS -> {
                            SecureLog.w(TAG, "insufficient_hops: ${path.value.hops.size} < ${SphinxLayer.HOPS}")
                            messages.mark(id, MessageRepository.STATUS_FAILED)
                            return@withLock null
                        }
                        else -> path.value.hops
                    }
                    // hop[i].destinationHash is the next relay (or the LXMF recipient on the last hop).
                    // Send the wrapped packet to hop[0]'s meshId, not hop[0].destinationHash.
                    val firstHopDest = selectedHops.first().peer.meshId.copyOf(SphinxLayer.DEST_LEN)
                    val hopMeshIds = selectedHops.map { it.peer.meshId }
                    val dests = sphinxHopDestinations(hopMeshIds, destinationMeshId)
                    val routedHops = selectedHops.mapIndexed { i, selectedHop ->
                        SphinxLayer.MixHop(
                            publicKey = selectedHop.peer.mixPublicKey,
                            destinationHash = dests[i],
                            delayBucket = RoutingProfile.MAX_PRIVACY.sampleDelayBucket(),
                        )
                    }
                    Prepared(routedHops, firstHopDest)
                }
            }
        } ?: return
        when (val pkt = sphinx.wrap(prepared.routedHops, wire)) {
            is AppResult.Success -> {
                val sendResult = reticulum.send(prepared.firstHopDest, sphinx.encode(pkt.value))
                val status = if (sendResult is AppResult.Success) {
                    MessageRepository.STATUS_SENT
                } else {
                    SecureLog.w(TAG, "reticulum.send failed on MAX_PRIVACY path: ${(sendResult as? AppResult.Failure)?.message}")
                    MessageRepository.STATUS_QUEUED
                }
                mutex.withLock { messages.mark(id, status) }
            }
            is AppResult.Failure -> mutex.withLock { messages.mark(id, MessageRepository.STATUS_QUEUED) }
        }
    }

    private data class PendingSend(
        val id: Long,
        val profile: RoutingProfile,
        val wire: ByteArray,
        val destinationMeshId: ByteArray,
    )

    companion object {
        const val TAG = "DraftQueue"
        const val MAX_QUEUED = 500
        const val TTL_MS = 7L * 24 * 3600 * 1000
        const val UNKNOWN_REGION = "UN"

        /**
         * hop[i] forwards to hop[i+1]; last hop forwards to the LXMF recipient.
         * The packet itself is sent to hop[0].meshId, not hop[0]'s destinationHash.
         */
        internal fun sphinxHopDestinations(
            hopMeshIds: List<ByteArray>,
            recipientMeshId: ByteArray,
        ): List<ByteArray> {
            return hopMeshIds.mapIndexed { i, _ ->
                val dest = if (i < hopMeshIds.lastIndex) hopMeshIds[i + 1] else recipientMeshId
                dest.copyOf(SphinxLayer.DEST_LEN)
            }
        }
    }
}
