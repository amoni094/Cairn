package com.privacymesh.core.db.room

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface RoomReplayTagDao {
    @Query("SELECT tag_hash FROM replay_tags WHERE epoch = :epoch")
    suspend fun tagsForEpoch(epoch: Long): List<ByteArray>

    @Query("SELECT tag_hash FROM replay_tags")
    suspend fun allHashes(): List<ByteArray>

    @Query("SELECT COUNT(*) FROM replay_tags WHERE tag_hash = :tagHash")
    suspend fun count(tagHash: ByteArray): Int

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(tag: RoomReplayTag): Long

    @Query("DELETE FROM replay_tags WHERE epoch < :epoch")
    suspend fun deleteOlderThan(epoch: Long)

    @Query("DELETE FROM replay_tags WHERE epoch < :epoch")
    suspend fun pruneOlderThan(epoch: Long): Int

    @Query("DELETE FROM replay_tags")
    suspend fun wipeAll()

    @Query("DELETE FROM replay_tags WHERE id IN (SELECT id FROM replay_tags ORDER BY inserted_at ASC LIMIT :limit)")
    suspend fun deleteOldest(limit: Int): Int
}
