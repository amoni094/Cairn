package com.privacymesh.core.db

import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.db.entities.ReplayTagEntity

internal class JvmReplayTagDao(
    private val db: JvmDatabase,
) : ReplayTagDao {
    override suspend fun tagsForEpoch(epoch: Long): List<ByteArray> =
        db.queryList("SELECT tag_hash FROM $TABLE WHERE epoch=?", { it.setLong(1, epoch) }) {
            it.getBytes(1)
        }

    override suspend fun allHashes(): List<ByteArray> =
        db.queryList("SELECT tag_hash FROM $TABLE") { it.getBytes(1) }

    override suspend fun allTags(): List<ByteArray> = allHashes()

    override suspend fun count(tagHash: ByteArray): Int =
        db.queryInt("SELECT COUNT(*) FROM $TABLE WHERE tag_hash=?") { it.setBytes(1, tagHash) }

    override suspend fun insert(tag: ReplayTagEntity): Long =
        db.update("INSERT OR IGNORE INTO $TABLE(tag_hash, epoch, inserted_at) VALUES (?,?,?)") { ps ->
            ps.setBytes(1, tag.tagHash)
            ps.setLong(2, tag.epoch)
            ps.setLong(3, tag.insertedAt)
        }.toLong()

    override suspend fun deleteOlderThan(epoch: Long) {
        db.update("DELETE FROM $TABLE WHERE epoch < ?") { it.setLong(1, epoch) }
    }

    override suspend fun pruneOlderThan(epoch: Long): Int =
        db.update("DELETE FROM $TABLE WHERE epoch < ?") { it.setLong(1, epoch) }

    override suspend fun wipeAll() {
        db.update("DELETE FROM $TABLE")
    }

    override suspend fun deleteOldest(limit: Int): Int {
        if (limit <= 0) return 0
        return db.update(
            "DELETE FROM $TABLE WHERE id IN (SELECT id FROM $TABLE ORDER BY inserted_at ASC LIMIT ?)",
        ) {
            it.setInt(1, limit)
        }
    }

    private companion object {
        const val TABLE = DatabaseNames.TABLE_REPLAY_TAGS
    }
}
