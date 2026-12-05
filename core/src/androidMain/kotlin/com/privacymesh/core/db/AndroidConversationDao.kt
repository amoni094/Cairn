package com.privacymesh.core.db

import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.entities.ConversationEntity
import com.privacymesh.core.db.room.RoomConversation
import com.privacymesh.core.db.room.RoomConversationDao
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

internal class AndroidConversationDao(
    private val room: RoomConversationDao,
) : ConversationDao {
    override fun observeAll(): Flow<List<ConversationEntity>> =
        room.observeAll().map { list -> list.map { it.toCommon() } }

    override suspend fun get(id: Long): ConversationEntity? = room.get(id)?.toCommon()

    override suspend fun byPeer(peerMeshId: ByteArray): ConversationEntity? =
        room.byPeer(peerMeshId)?.toCommon()

    override suspend fun byIdentityX25519(identityX25519: ByteArray): ConversationEntity? =
        room.byIdentityX25519(identityX25519)?.toCommon()

    override suspend fun upsert(entity: ConversationEntity): Long =
        room.upsert(RoomConversation.from(entity))

    override suspend fun update(entity: ConversationEntity) {
        room.update(RoomConversation.from(entity))
    }
}
