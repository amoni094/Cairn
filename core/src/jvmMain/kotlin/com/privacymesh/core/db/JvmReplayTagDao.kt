package com.privacymesh.core.db

import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.db.entities.ReplayTagEntity

internal class JvmReplayTagDao(
    private val db: JvmDatabase,
) : ReplayTagDao {
    override suspend fun tagsForEpoch(epoch: Long): List<ByteArray> {
        db.query("SELECT tag_hash FROM replay_tags WHERE epoch=?") { it.setLong(1, epoch) }.use { rs ->
            val out = mutableListOf<ByteArray>()
            while (rs.next()) out.add(rs.getBytes(1))
            return out
        }
    }

    override suspend fun allHashes(): List<ByteArray> {
        db.query("SELECT tag_hash FROM replay_tags").use { rs ->
            val out = mutableListOf<ByteArray>()
            while (rs.next()) out.add(rs.getBytes(1))
            return out
        }
    }

    override suspend fun count(tagHash: ByteArray): Int {
        db.query("SELECT COUNT(*) FROM replay_tags WHERE tag_hash=?") {
            it.setBytes(1, tagHash)
        }.use { rs ->
            return if (rs.next()) rs.getInt(1) else 0
        }
    }

    override suspend fun insert(tag: ReplayTagEntity): Long {
        return db.insert(
            "INSERT OR IGNORE INTO replay_tags(tag_hash, epoch, inserted_at) VALUES (?,?,?)",
        ) { ps ->
            ps.setBytes(1, tag.tagHash)
            ps.setLong(2, tag.epoch)
            ps.setLong(3, tag.insertedAt)
        }
    }

    override suspend fun deleteOlderThan(epoch: Long) {
        db.update("DELETE FROM replay_tags WHERE epoch < ?") { it.setLong(1, epoch) }
    }

    override suspend fun wipeAll() {
        db.update("DELETE FROM replay_tags")
    }
}
