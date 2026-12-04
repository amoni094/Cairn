package com.privacymesh.core.db

import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.entities.MessageEntity
import com.privacymesh.core.routing.RoutingProfile
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow

internal class JvmMessageDao(
    private val db: JvmDatabase,
) : MessageDao {
    private val flows = mutableMapOf<Long, MutableStateFlow<List<MessageEntity>>>()

    override fun observeByConversation(conversationId: Long): Flow<List<MessageEntity>> {
        return synchronized(flows) {
            flows.getOrPut(conversationId) { MutableStateFlow(load(conversationId)) }
        }
    }

    override suspend fun latest(conversationId: Long): MessageEntity? {
        db.query(
            "SELECT * FROM messages WHERE conversation_id=? ORDER BY timestamp DESC LIMIT 1",
        ) { it.setLong(1, conversationId) }.use { rs ->
            return if (rs.next()) read(rs) else null
        }
    }

    override suspend fun insert(message: MessageEntity): Long {
        val id = db.insert(
            """
            INSERT INTO messages(conversation_id, content, sender_mesh_id, timestamp, status,
            routing_profile) VALUES (?,?,?,?,?,?)
            """.trimIndent(),
        ) { ps ->
            ps.setLong(1, message.conversationId)
            ps.setBytes(2, message.content)
            ps.setBytes(3, message.senderMeshId)
            ps.setLong(4, message.timestamp)
            ps.setString(5, message.status)
            ps.setString(6, message.routingProfile.name)
        }
        publish(message.conversationId)
        return id
    }

    override suspend fun updateStatus(id: Long, status: String) {
        db.update("UPDATE messages SET status=? WHERE id=?") {
            it.setString(1, status)
            it.setLong(2, id)
        }
        flows.keys.forEach { publish(it) }
    }

    private fun publish(conversationId: Long) {
        synchronized(flows) {
            flows[conversationId]?.value = load(conversationId)
        }
    }

    private fun load(conversationId: Long): List<MessageEntity> {
        db.query(
            "SELECT * FROM messages WHERE conversation_id=? ORDER BY timestamp ASC",
        ) { it.setLong(1, conversationId) }.use { rs ->
            val out = mutableListOf<MessageEntity>()
            while (rs.next()) out.add(read(rs))
            return out
        }
    }

    private fun read(rs: java.sql.ResultSet): MessageEntity = MessageEntity(
        id = rs.getLong("id"),
        conversationId = rs.getLong("conversation_id"),
        content = rs.getBytes("content"),
        senderMeshId = rs.getBytes("sender_mesh_id"),
        timestamp = rs.getLong("timestamp"),
        status = rs.getString("status"),
        routingProfile = RoutingProfile.valueOf(rs.getString("routing_profile")),
    )
}
