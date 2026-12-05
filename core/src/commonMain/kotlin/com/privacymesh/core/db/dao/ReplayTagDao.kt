package com.privacymesh.core.db.dao

import com.privacymesh.core.db.entities.ReplayTagEntity

/** Persistence for Sphinx replay tags. */
interface ReplayTagDao {
    suspend fun tagsForEpoch(epoch: Long): List<ByteArray>
    suspend fun allHashes(): List<ByteArray>
    suspend fun allTags(): List<ByteArray>
    suspend fun count(tagHash: ByteArray): Int
    suspend fun insert(tag: ReplayTagEntity): Long
    suspend fun deleteOlderThan(epoch: Long)
    suspend fun pruneOlderThan(epoch: Long): Int
    suspend fun wipeAll()
    suspend fun deleteOldest(limit: Int): Int
}
