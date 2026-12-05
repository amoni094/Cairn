package com.privacymesh.core.messaging

import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.entities.MessageEntity
import com.privacymesh.core.routing.RoutingProfile
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

/**
 * Persistence for sealed message rows and status transitions.
 */
@Singleton
class MessageRepository @Inject constructor(
    private val messageDao: MessageDao,
) {
    /** Live messages for a conversation, ordered by the DAO. */
    fun observe(conversationId: Long): Flow<List<MessageEntity>> =
        messageDao.observeByConversation(conversationId)

    /** Insert an outbound sealed payload as [STATUS_QUEUED] and return the row id. */
    suspend fun insertOutbound(
        conversationId: Long,
        sealedContent: ByteArray,
        senderMeshId: ByteArray,
        profile: RoutingProfile,
    ): Long = withContext(Dispatchers.IO) {
        messageDao.insert(
            MessageEntity(
                conversationId = conversationId,
                content = sealedContent.copyOf(),
                senderMeshId = senderMeshId.copyOf(),
                timestamp = System.currentTimeMillis(),
                status = STATUS_QUEUED,
                routingProfile = profile,
            ),
        )
    }

    /** Update the status column for [id]. */
    suspend fun mark(id: Long, status: String) = withContext(Dispatchers.IO) {
        messageDao.updateStatus(id, status)
    }

    suspend fun countQueued(): Int = withContext(Dispatchers.IO) {
        messageDao.countQueued()
    }

    suspend fun deleteOldestQueued() = withContext(Dispatchers.IO) {
        messageDao.deleteOldestQueued()
    }

    suspend fun deleteOlderThan(cutoff: Long) = withContext(Dispatchers.IO) {
        messageDao.deleteOlderThan(cutoff)
    }

    suspend fun listQueued(): List<MessageEntity> = withContext(Dispatchers.IO) {
        messageDao.listQueued()
    }

    companion object {
        const val STATUS_QUEUED = "queued"
        const val STATUS_SENT = "sent"
        const val STATUS_FAILED = "failed"
        const val STATUS_RECEIVED = "received"
    }
}
