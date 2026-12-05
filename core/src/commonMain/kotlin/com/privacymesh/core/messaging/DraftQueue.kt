package com.privacymesh.core.messaging

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.network.ReticulumBridge
import com.privacymesh.core.routing.BearerType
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
    private val tracker: MixCapableTracker,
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
            try {
                val conversation = conversations.get(draft.conversationId)
                    ?: return@withLock AppResult.Failure("Conversation not found")
                val peerPublicKey = conversation.peerX25519PublicKey
                    ?: return@withLock AppResult.Failure("Peer X25519 public key unknown; cannot seal envelope")
                val senderPrivate = keys.identityX25519Private().getOrNull()
                    ?: return@withLock AppResult.Failure("Local X25519 private key unavailable")
                try {
                    val sealed = envelope.seal(
                        recipientPublic = peerPublicKey,
                        senderPrivate = senderPrivate,
                        plaintext = draft.plaintext,
                    )
                    if (sealed is AppResult.Failure) return@withLock sealed
                    val wire = envelope.encode((sealed as AppResult.Success).value)
                    val id = messages.insertOutbound(draft.conversationId, wire, meshId, profile)
                    conversations.touch(draft.conversationId, draft.profileOverride)
                    trySend(id, profile, wire, conversation.peerMeshId)
                    AppResult.Success(id)
                } finally {
                    senderPrivate.fill(0)
                }
            } finally {
                meshId.fill(0)
            }
        }
    }

    private suspend fun trySend(id: Long, profile: RoutingProfile, wire: ByteArray, destinationMeshId: ByteArray) {
        when (profile) {
            RoutingProfile.MAX_PRIVACY -> {
                val candidates = tracker.mixSet().map { peer ->
                    val idHex = peer.meshId.joinToString("") { b -> "%02x".format(b) }
                    PathSelector.CandidateHop(
                        peer = peer,
                        inboundBearer = if (peer.interfaceIsRf) BearerType.WIFI_LAN else BearerType.INTERNET_TCP,
                        estimatedRttMs = 50L,
                        loopFailRate = 0.0,
                        geographicRegion = peer.jurisdiction ?: "UN",
                        rfNeighbourhood = idHex,
                        inviteLineage = idHex,
                    )
                }
                val path = pathSelector.select(
                    profile = profile,
                    candidates = candidates,
                    destinationMeshId = destinationMeshId,
                    messageId = id,
                )
                if (path is AppResult.Failure) {
                    messages.mark(id, MessageRepository.STATUS_QUEUED)
                    return
                }
                val hops = (path as AppResult.Success).value.hops.map { hop ->
                    SphinxLayer.MixHop(
                        publicKey = hop.peer.mixPublicKey,
                        destinationHash = hop.peer.meshId.copyOf(SphinxLayer.DEST_LEN),
                        delayBucket = 0,
                    )
                }
                if (hops.size != SphinxLayer.HOPS) {
                    messages.mark(id, MessageRepository.STATUS_QUEUED)
                    return
                }
                when (val pkt = sphinx.wrap(hops, wire)) {
                    is AppResult.Success -> {
                        reticulum.send(hops.first().destinationHash, sphinx.encode(pkt.value))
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
