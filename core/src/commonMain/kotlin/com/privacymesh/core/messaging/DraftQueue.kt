package com.privacymesh.core.messaging

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.ReticulumBridge
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Outbound queue. MAX_PRIVACY messages never flush over a path that failed
 * diversity checks. Drafts persist as STATUS_QUEUED rows.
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
) {
    private val mutex = Mutex()

    data class Draft(
        val conversationId: Long,
        val plaintext: ByteArray,
        val profileOverride: RoutingProfile? = null,
    )

    suspend fun enqueue(draft: Draft): AppResult<Long> = withContext(Dispatchers.IO) {
        mutex.withLock {
            val profile = draft.profileOverride ?: preferences.profile()
            val meshId = keys.meshId().getOrNull()
                ?: return@withLock AppResult.Failure("No mesh identity")
            // TODO: resolve the peer's X25519 public key from ConversationManager/PeerDao.
            // For Phase 1, the sender's seed is used as a private scalar and the
            // recipient's announced mixPublicKey is used as the peer public key.
            // Both must be real 32-byte X25519 values — zeros are rejected by sharedSecret().
            val conversation = conversations.get(draft.conversationId)
                ?: return@withLock AppResult.Failure("Conversation not found")
            val peerPublicKey = conversation.peerX25519PublicKey
                ?: return@withLock AppResult.Failure("Peer X25519 public key unknown; cannot seal envelope")
            val senderPrivate = keys.identityX25519Private().getOrNull()
                ?: return@withLock AppResult.Failure("Local X25519 private key unavailable")
            val sealed = envelope.seal(
                recipientPublic = peerPublicKey,
                senderPrivate = senderPrivate,
                plaintext = draft.plaintext,
            )
            senderPrivate.fill(0)
            if (sealed is AppResult.Failure) return@withLock sealed
            val wire = envelope.encode((sealed as AppResult.Success).value)
            val id = messages.insertOutbound(draft.conversationId, wire, meshId, profile)
            conversations.touch(draft.conversationId, draft.profileOverride)
            trySend(id, profile, wire)
            AppResult.Success(id)
        }
    }

    private suspend fun trySend(id: Long, profile: RoutingProfile, wire: ByteArray) {
        when (profile) {
            RoutingProfile.MAX_PRIVACY -> {
                val path = pathSelector.select(profile, emptyList())
                if (path is AppResult.Failure) {
                    messages.mark(id, MessageRepository.STATUS_QUEUED)
                    return
                }
                val hops = emptyList<SphinxLayer.MixHop>()
                if (hops.size != SphinxLayer.HOPS) {
                    messages.mark(id, MessageRepository.STATUS_QUEUED)
                    return
                }
                when (val pkt = sphinx.wrap(hops, wire)) {
                    is AppResult.Success -> {
                        reticulum.send(ByteArray(16), pkt.value.payload)
                        messages.mark(id, MessageRepository.STATUS_SENT)
                    }
                    is AppResult.Failure -> messages.mark(id, MessageRepository.STATUS_QUEUED)
                }
            }
            RoutingProfile.SOS -> messages.mark(id, MessageRepository.STATUS_FAILED)
            else -> {
                reticulum.send(ByteArray(16), wire)
                messages.mark(id, MessageRepository.STATUS_QUEUED)
            }
        }
    }
}
