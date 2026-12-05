package com.privacymesh.core.messaging

import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.entities.ConversationEntity
import com.privacymesh.core.routing.RoutingProfile
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

/**
 * Observe, create, and touch conversation rows for a peer mesh id.
 */
@Singleton
class ConversationManager @Inject constructor(
    private val conversationDao: ConversationDao,
) {
    /** Live list of all conversations, newest activity first as ordered by the DAO. */
    fun observeAll(): Flow<List<ConversationEntity>> = conversationDao.observeAll()

    /** Load a conversation by row id, or null if missing. */
    suspend fun get(id: Long): ConversationEntity? = withContext(Dispatchers.IO) {
        conversationDao.get(id)
    }

    /** Return the existing conversation for [peerMeshId], or insert a new row. */
    suspend fun getOrCreate(peerMeshId: ByteArray, displayName: String): ConversationEntity =
        withContext(Dispatchers.IO) {
            conversationDao.byPeer(peerMeshId) ?: run {
                val now = System.currentTimeMillis()
                val id = conversationDao.upsert(
                    ConversationEntity(
                        peerMeshId = peerMeshId,
                        displayName = displayName,
                        lastMessageTime = now,
                        profileOverride = null,
                    ),
                )
                conversationDao.get(id) ?: ConversationEntity(
                    id = id,
                    peerMeshId = peerMeshId,
                    displayName = displayName,
                    lastMessageTime = now,
                )
            }
        }

    /** Bump [lastMessageTime] and optionally replace [profileOverride]. */
    suspend fun touch(id: Long, profileOverride: RoutingProfile? = null) = withContext(Dispatchers.IO) {
        val existing = conversationDao.get(id) ?: return@withContext
        conversationDao.update(
            existing.copy(
                lastMessageTime = System.currentTimeMillis(),
                profileOverride = profileOverride ?: existing.profileOverride,
            ),
        )
    }
}
