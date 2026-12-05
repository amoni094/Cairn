package com.privacymesh.core.db.dao

import com.privacymesh.core.db.entities.ConversationEntity
import kotlinx.coroutines.flow.Flow

/** Persistence for conversations. ViewModels must go through ConversationManager. */
interface ConversationDao {
    fun observeAll(): Flow<List<ConversationEntity>>
    suspend fun get(id: Long): ConversationEntity?
    suspend fun byPeer(peerMeshId: ByteArray): ConversationEntity?
    suspend fun byIdentityX25519(identityX25519: ByteArray): ConversationEntity?
    suspend fun upsert(entity: ConversationEntity): Long
    suspend fun update(entity: ConversationEntity)
}
