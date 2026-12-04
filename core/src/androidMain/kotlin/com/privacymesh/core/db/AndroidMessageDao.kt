package com.privacymesh.core.db

import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.entities.MessageEntity
import com.privacymesh.core.db.room.RoomMessage
import com.privacymesh.core.db.room.RoomMessageDao
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

internal class AndroidMessageDao(
    private val room: RoomMessageDao,
) : MessageDao {
    override fun observeByConversation(conversationId: Long): Flow<List<MessageEntity>> =
        room.observeByConversation(conversationId).map { list -> list.map { it.toCommon() } }

    override suspend fun latest(conversationId: Long): MessageEntity? =
        room.latest(conversationId)?.toCommon()

    override suspend fun insert(message: MessageEntity): Long =
        room.insert(RoomMessage.from(message))

    override suspend fun updateStatus(id: Long, status: String) {
        room.updateStatus(id, status)
    }
}
