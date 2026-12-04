package com.privacymesh.core.messaging

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.entities.ConversationEntity
import com.privacymesh.core.routing.RoutingProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

@Singleton
class ConversationManager @Inject constructor(
    private val conversationDao: ConversationDao,
) {
    fun observeAll(): Flow<List<ConversationEntity>> = conversationDao.observeAll()

    suspend fun get(id: Long): ConversationEntity? = withContext(Dispatchers.IO) {
        conversationDao.get(id)
    }

    suspend fun getOrCreate(peerMeshId: ByteArray, displayName: String): ConversationEntity =
        withContext(Dispatchers.IO) {
            conversationDao.byPeer(peerMeshId) ?: run {
                val id = conversationDao.upsert(
                    ConversationEntity(
                        peerMeshId = peerMeshId,
                        displayName = displayName,
                        lastMessageTime = System.currentTimeMillis(),
                        profileOverride = null,
                    ),
                )
                conversationDao.get(id) ?: ConversationEntity(
                    id = id,
                    peerMeshId = peerMeshId,
                    displayName = displayName,
                    lastMessageTime = System.currentTimeMillis(),
                )
            }
        }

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
