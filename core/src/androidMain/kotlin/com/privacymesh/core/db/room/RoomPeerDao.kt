package com.privacymesh.core.db.room

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface RoomPeerDao {
    @Query("SELECT * FROM peers ORDER BY last_seen DESC")
    fun observeAll(): Flow<List<RoomPeer>>

    @Query("SELECT * FROM peers WHERE is_mix_capable = 1")
    suspend fun mixCapable(): List<RoomPeer>

    @Query("SELECT * FROM peers WHERE is_internet_capable = 1")
    suspend fun internetCapable(): List<RoomPeer>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(peer: RoomPeer): Long

    @Query("DELETE FROM peers WHERE last_seen < :cutoff")
    suspend fun expireOlderThan(cutoff: Long)
}
