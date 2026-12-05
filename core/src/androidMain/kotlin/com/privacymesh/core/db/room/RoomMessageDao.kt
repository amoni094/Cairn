package com.privacymesh.core.db.room

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface RoomMessageDao {
    @Query("SELECT * FROM messages WHERE conversation_id = :conversationId ORDER BY timestamp ASC")
    fun observeByConversation(conversationId: Long): Flow<List<RoomMessage>>

    @Query("SELECT * FROM messages WHERE conversation_id = :conversationId ORDER BY timestamp DESC LIMIT 1")
    suspend fun latest(conversationId: Long): RoomMessage?

    @Insert
    suspend fun insert(message: RoomMessage): Long

    @Query("UPDATE messages SET status = :status WHERE id = :id")
    suspend fun updateStatus(id: Long, status: String)

    @Query("SELECT COUNT(*) FROM messages WHERE status = 'queued'")
    suspend fun countQueued(): Int

    @Query(
        "DELETE FROM messages WHERE id = (SELECT id FROM messages WHERE status = 'queued' ORDER BY timestamp ASC LIMIT 1)",
    )
    suspend fun deleteOldestQueued()

    @Query("DELETE FROM messages WHERE status = 'queued' AND timestamp < :cutoff")
    suspend fun deleteOlderThan(cutoff: Long)

    @Query("SELECT * FROM messages WHERE status = 'queued' ORDER BY timestamp ASC")
    suspend fun listQueued(): List<RoomMessage>
}
