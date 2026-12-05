package com.privacymesh.core.db

import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.db.entities.ReplayTagEntity
import com.privacymesh.core.db.room.RoomReplayTag
import com.privacymesh.core.db.room.RoomReplayTagDao

internal class AndroidReplayTagDao(
    private val room: RoomReplayTagDao,
) : ReplayTagDao {
    override suspend fun tagsForEpoch(epoch: Long): List<ByteArray> = room.tagsForEpoch(epoch)

    override suspend fun allHashes(): List<ByteArray> = room.allHashes()

    override suspend fun allTags(): List<ByteArray> = room.allHashes()

    override suspend fun count(tagHash: ByteArray): Int = room.count(tagHash)

    override suspend fun insert(tag: ReplayTagEntity): Long = room.insert(RoomReplayTag.from(tag))

    override suspend fun deleteOlderThan(epoch: Long) {
        room.deleteOlderThan(epoch)
    }

    override suspend fun pruneOlderThan(epoch: Long): Int = room.pruneOlderThan(epoch)

    override suspend fun wipeAll() {
        room.wipeAll()
    }

    override suspend fun deleteOldest(limit: Int): Int = room.deleteOldest(limit)
}
