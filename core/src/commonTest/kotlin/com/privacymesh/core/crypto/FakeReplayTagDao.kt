package com.privacymesh.core.crypto

import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.db.entities.ReplayTagEntity
import com.privacymesh.core.util.constantTimeEquals

internal class FakeReplayTagDao : ReplayTagDao {
    private val rows = mutableListOf<ReplayTagEntity>()
    private var nextId = 1L

    override suspend fun tagsForEpoch(epoch: Long): List<ByteArray> =
        rows.filter { it.epoch == epoch }.map { it.tagHash }

    override suspend fun allHashes(): List<ByteArray> = rows.map { it.tagHash }

    override suspend fun allTags(): List<ByteArray> = allHashes()

    override suspend fun count(tagHash: ByteArray): Int =
        rows.count { it.tagHash.constantTimeEquals(tagHash) }

    override suspend fun insert(tag: ReplayTagEntity): Long {
        if (rows.any { it.tagHash.constantTimeEquals(tag.tagHash) }) return 0L
        val stored = tag.copy(id = nextId++)
        rows.add(stored)
        return stored.id
    }

    override suspend fun deleteOlderThan(epoch: Long) {
        rows.removeAll { it.epoch < epoch }
    }

    override suspend fun pruneOlderThan(epoch: Long): Int {
        val before = rows.size
        rows.removeAll { it.epoch < epoch }
        return before - rows.size
    }

    override suspend fun wipeAll() {
        rows.clear()
    }

    override suspend fun deleteOldest(limit: Int): Int {
        if (limit <= 0) return 0
        val n = limit.coerceAtMost(rows.size)
        repeat(n) { rows.removeAt(0) }
        return n
    }
}
