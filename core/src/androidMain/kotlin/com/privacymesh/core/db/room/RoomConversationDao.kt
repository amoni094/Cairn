package com.privacymesh.core.db.room

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface RoomConversationDao {
    @Query("SELECT * FROM conversations ORDER BY last_message_time DESC")
    fun observeAll(): Flow<List<RoomConversation>>

    @Query("SELECT * FROM conversations WHERE id = :id")
    suspend fun get(id: Long): RoomConversation?

    @Query("SELECT * FROM conversations WHERE peer_mesh_id = :peerMeshId LIMIT 1")
    suspend fun byPeer(peerMeshId: ByteArray): RoomConversation?

    @Query("SELECT * FROM conversations WHERE identity_x25519 = :identityX25519 LIMIT 1")
    suspend fun byIdentityX25519(identityX25519: ByteArray): RoomConversation?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: RoomConversation): Long

    @Update
    suspend fun update(entity: RoomConversation)
}
