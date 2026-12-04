package com.privacymesh.core.db.room

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey
import com.privacymesh.core.db.entities.MessageEntity
import com.privacymesh.core.routing.RoutingProfile

@Entity(
    tableName = "messages",
    foreignKeys = [
        ForeignKey(
            entity = RoomConversation::class,
            parentColumns = ["id"],
            childColumns = ["conversation_id"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
    indices = [Index("conversation_id")],
)
data class RoomMessage(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    @ColumnInfo(name = "conversation_id") val conversationId: Long,
    val content: ByteArray,
    @ColumnInfo(name = "sender_mesh_id") val senderMeshId: ByteArray,
    val timestamp: Long,
    val status: String,
    @ColumnInfo(name = "routing_profile") val routingProfile: RoutingProfile,
) {
    fun toCommon(): MessageEntity = MessageEntity(
        id = id,
        conversationId = conversationId,
        content = content,
        senderMeshId = senderMeshId,
        timestamp = timestamp,
        status = status,
        routingProfile = routingProfile,
    )

    companion object {
        fun from(entity: MessageEntity): RoomMessage = RoomMessage(
            id = entity.id,
            conversationId = entity.conversationId,
            content = entity.content,
            senderMeshId = entity.senderMeshId,
            timestamp = entity.timestamp,
            status = entity.status,
            routingProfile = entity.routingProfile,
        )
    }
}
