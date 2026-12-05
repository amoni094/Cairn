package com.privacymesh.core.messaging

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.entities.MessageEntity
import com.privacymesh.core.routing.RoutingProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

@Singleton
class MessageRepository @Inject constructor(
    private val messageDao: MessageDao,
) {
    fun observe(conversationId: Long): Flow<List<MessageEntity>> =
        messageDao.observeByConversation(conversationId)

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

    suspend fun mark(id: Long, status: String) = withContext(Dispatchers.IO) {
        messageDao.updateStatus(id, status)
    }

    companion object {
        const val STATUS_QUEUED = "queued"
        const val STATUS_SENT = "sent"
        const val STATUS_FAILED = "failed"
        const val STATUS_RECEIVED = "received"
    }
}
