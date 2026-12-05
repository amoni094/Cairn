package com.privacymesh.core.db.dao

import com.privacymesh.core.db.entities.MessageEntity
import kotlinx.coroutines.flow.Flow

/** Persistence for messages. ViewModels must go through MessageRepository. */
interface MessageDao {
    fun observeByConversation(conversationId: Long): Flow<List<MessageEntity>>
    suspend fun latest(conversationId: Long): MessageEntity?
    suspend fun insert(message: MessageEntity): Long
    suspend fun updateStatus(id: Long, status: String)
    suspend fun countQueued(): Int
    suspend fun deleteOldestQueued()
    suspend fun deleteOlderThan(cutoff: Long)
    suspend fun listQueued(): List<MessageEntity>
}
