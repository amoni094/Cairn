package com.privacymesh.core.messaging

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.network.ReticulumBridge
import com.privacymesh.core.routing.PathSelector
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
                val senderPrivate = keys.identityX25519Private().getOrNull()
                    ?: return@withLock AppResult.Failure("Local X25519 private key unavailable")
                try {
                    when (val sealed = envelope.seal(peerPublicKey, senderPrivate, draft.plaintext)) {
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
                    senderPrivate.fill(0)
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
            val idHex = peer.meshId.joinToString("") { b -> "%02x".format(b) }
            PathSelector.CandidateHop(
                peer = peer,
                inboundBearer = peer.inboundBearer,
                estimatedRttMs = DEFAULT_ESTIMATED_RTT_MS,
                loopFailRate = 0.0,
                geographicRegion = peer.jurisdiction ?: UNKNOWN_REGION,
                rfNeighbourhood = peer.rfNeighbourhood ?: idHex,
                inviteLineage = idHex,
            )
        }
        val path = pathSelector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = candidates,
            destinationMeshId = destinationMeshId,
            messageId = id,
        )
        mutex.withLock {
            if (messages.listQueued().none { it.id == id }) return@withLock
            when (path) {
                is AppResult.Failure -> return@withLock
                is AppResult.Success -> {
                    val mapped = path.value.hops.map { hop ->
                        SphinxLayer.MixHop(
                            publicKey = hop.peer.mixPublicKey,
                            destinationHash = hop.peer.meshId.copyOf(SphinxLayer.DEST_LEN),
                            delayBucket = 0,
                        )
                    }
                    val hops = when {
                        mapped.size > SphinxLayer.HOPS -> mapped.take(SphinxLayer.HOPS)
                        mapped.size < SphinxLayer.HOPS -> {
                            SecureLog.w(TAG, "insufficient_hops: ${mapped.size} < ${SphinxLayer.HOPS}")
                            messages.mark(id, MessageRepository.STATUS_FAILED)
                            return@withLock
                        }
                        else -> mapped
                    }
                    when (val pkt = sphinx.wrap(hops, wire)) {
                        is AppResult.Success -> {
                            val sendResult = reticulum.send(hops.first().destinationHash, sphinx.encode(pkt.value))
                            val status = if (sendResult is AppResult.Success) {
                                MessageRepository.STATUS_SENT
                            } else {
                                SecureLog.w(TAG, "reticulum.send failed on MAX_PRIVACY path: ${(sendResult as? AppResult.Failure)?.message}")
                                MessageRepository.STATUS_QUEUED
                            }
                            messages.mark(id, status)
                        }
                        is AppResult.Failure -> messages.mark(id, MessageRepository.STATUS_QUEUED)
                    }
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
        const val DEFAULT_ESTIMATED_RTT_MS = 50L
        const val UNKNOWN_REGION = "UN"
    }
}
