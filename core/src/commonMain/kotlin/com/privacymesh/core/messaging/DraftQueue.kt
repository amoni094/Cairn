package com.privacymesh.core.messaging

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.DummyPartnerEmitter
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
    private val dummyPartner: DummyPartnerEmitter? = null,
) {
    private val mutex = Mutex()
    /** Row ids currently wrapping/sending; claimed under [mutex] so enqueue+flush cannot double-send. */
    private val inFlight = mutableSetOf<Long>()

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
        val coverOn = preferences.profile().usesCoverTraffic
        for (row in queued) {
            if (coverOn && row.routingProfile == RoutingProfile.MAX_PRIVACY) continue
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
                val slotCover = send.profile == RoutingProfile.MAX_PRIVACY &&
                    preferences.profile().usesCoverTraffic
                if (!slotCover) {
                    trySend(send.id, send.profile, send.wire, send.destinationMeshId)
                }
                AppResult.Success(send.id)
            }
        }
    }

    private suspend fun trySend(id: Long, profile: RoutingProfile, wire: ByteArray, destinationMeshId: ByteArray) {
        val claimed = mutex.withLock {
            if (id in inFlight) return@withLock false
            if (messages.listQueued().none { it.id == id }) return@withLock false
            inFlight.add(id)
            true
        }
        if (!claimed) return
        val status = try {
            when (profile) {
                RoutingProfile.MAX_PRIVACY -> sendMaxPrivacy(id, wire, destinationMeshId)
                else -> sendDirect(profile, wire, destinationMeshId)
            }
        } catch (t: Throwable) {
            SecureLog.w(TAG, "send failed; re-queueing")
            MessageRepository.STATUS_QUEUED
        }
        mutex.withLock {
            inFlight.remove(id)
            messages.mark(id, status)
        }
        if (status == MessageRepository.STATUS_SENT) {
            dummyPartner?.onRealSent(destinationMeshId, DummyPartnerEmitter.padBucketForWire(wire))
        }
    }

    /**
     * Next MAX_PRIVACY queued inner, or null. Does not claim the row.
     */
    suspend fun peekNext(): ByteArray? = mutex.withLock {
        messages.listQueued().firstOrNull {
            it.routingProfile == RoutingProfile.MAX_PRIVACY && it.id !in inFlight
        }?.content
    }

    /**
     * Cover-slot send: wrap and send one queued MAX_PRIVACY draft. Returns the
     * on-wire Sphinx blob, or null if nothing was ready.
     */
    suspend fun sendNextSlotted(): ByteArray? = withContext(Dispatchers.IO) {
        val claimed = mutex.withLock {
            messages.listQueued().firstOrNull {
                it.routingProfile == RoutingProfile.MAX_PRIVACY && it.id !in inFlight
            }?.also { inFlight.add(it.id) }
        } ?: return@withContext null
        val conversation = conversations.get(claimed.conversationId)
        if (conversation == null) {
            mutex.withLock { inFlight.remove(claimed.id) }
            return@withContext null
        }
        val wire = try {
            wrapMaxPrivacy(claimed.id, claimed.content, conversation.peerMeshId)
        } catch (_: Throwable) {
            null
        }
        mutex.withLock {
            inFlight.remove(claimed.id)
            if (wire != null) messages.mark(claimed.id, MessageRepository.STATUS_SENT)
            else messages.mark(claimed.id, MessageRepository.STATUS_QUEUED)
        }
        if (wire != null) {
            dummyPartner?.onRealSent(
                conversation.peerMeshId,
                DummyPartnerEmitter.padBucketForWire(claimed.content),
            )
        }
        wire
    }

    private suspend fun sendDirect(
        @Suppress("UNUSED_PARAMETER") profile: RoutingProfile,
        wire: ByteArray,
        destinationMeshId: ByteArray,
    ): String {
        val destHash = destinationMeshId.copyOf(SphinxLayer.DEST_LEN)
        val sendResult = reticulum.send(destHash, wire)
        return if (sendResult is AppResult.Success) {
            MessageRepository.STATUS_SENT
        } else {
            SecureLog.w(TAG, "reticulum.send failed")
            MessageRepository.STATUS_QUEUED
        }
    }

    private suspend fun sendMaxPrivacy(id: Long, wire: ByteArray, destinationMeshId: ByteArray): String {
        return wrapMaxPrivacy(id, wire, destinationMeshId)?.let { MessageRepository.STATUS_SENT }
            ?: MessageRepository.STATUS_QUEUED
    }

    private suspend fun wrapMaxPrivacy(id: Long, wire: ByteArray, destinationMeshId: ByteArray): ByteArray? {
        val candidates = tracker.mixSet().map { peer ->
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
            destinationMeshId = destinationMeshId,
            messageId = id,
        )
        return when (path) {
            is AppResult.Failure -> null
            is AppResult.Success -> {
                val selectedHops = when {
                    path.value.hops.size > SphinxLayer.HOPS -> path.value.hops.take(SphinxLayer.HOPS)
                    path.value.hops.size < SphinxLayer.HOPS -> {
                        SecureLog.w(TAG, "insufficient hops; dropping")
                        return null
                    }
                    else -> path.value.hops
                }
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
                when (val pkt = sphinx.wrap(routedHops, wire)) {
                    is AppResult.Success -> {
                        val encoded = sphinx.encode(pkt.value)
                        val sendResult = reticulum.send(firstHopDest, encoded)
                        if (sendResult is AppResult.Success) encoded else {
                            SecureLog.w(TAG, "reticulum.send failed")
                            null
                        }
                    }
                    is AppResult.Failure -> null
                }
            }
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
