package com.privacymesh.core.db.room

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.privacymesh.core.db.entities.ConversationEntity
import com.privacymesh.core.routing.RoutingProfile

@Entity(
    tableName = "conversations",
    indices = [Index(value = ["peer_mesh_id"], unique = true)],
)
data class RoomConversation(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    @ColumnInfo(name = "peer_mesh_id") val peerMeshId: ByteArray,
    @ColumnInfo(name = "display_name") val displayName: String,
    @ColumnInfo(name = "last_message_time") val lastMessageTime: Long,
    @ColumnInfo(name = "profile_override") val profileOverride: RoutingProfile? = null,
    @ColumnInfo(name = "peer_x25519_public_key") val peerX25519PublicKey: ByteArray? = null,
    @ColumnInfo(name = "identity_x25519") val identityX25519: ByteArray? = null,
    @ColumnInfo(name = "routing_mesh_id") val routingMeshId: ByteArray? = null,
    @ColumnInfo(name = "sign_public_key") val signPublicKey: ByteArray? = null,
) {
    fun toCommon(): ConversationEntity = ConversationEntity(
        id = id,
        peerMeshId = peerMeshId,
        displayName = displayName,
        lastMessageTime = lastMessageTime,
        profileOverride = profileOverride,
        peerX25519PublicKey = peerX25519PublicKey,
        identityX25519 = identityX25519,
        routingMeshId = routingMeshId,
        signPublicKey = signPublicKey,
    )

    companion object {
        fun from(entity: ConversationEntity): RoomConversation = RoomConversation(
            id = entity.id,
            peerMeshId = entity.peerMeshId,
            displayName = entity.displayName,
            lastMessageTime = entity.lastMessageTime,
            profileOverride = entity.profileOverride,
            peerX25519PublicKey = entity.peerX25519PublicKey,
            identityX25519 = entity.identityX25519,
            routingMeshId = entity.routingMeshId,
            signPublicKey = entity.signPublicKey,
        )
    }
}
