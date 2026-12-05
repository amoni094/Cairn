package com.privacymesh.core.db

import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.entities.PeerEntity
import java.sql.ResultSet
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal class JvmPeerDao(
    private val db: JvmDatabase,
) : PeerDao {
    private val flow = MutableStateFlow(loadAll())

    override fun observeAll(): Flow<List<PeerEntity>> = flow.asStateFlow()

    override suspend fun mixCapable(): List<PeerEntity> =
        load("SELECT * FROM $TABLE WHERE is_mix_capable=1")

    override suspend fun internetCapable(): List<PeerEntity> =
        load("SELECT * FROM $TABLE WHERE is_internet_capable=1")

    override suspend fun upsert(peer: PeerEntity): Long {
        val id = db.insert(
            """
            INSERT INTO $TABLE(mesh_id, display_name, is_mix_capable, is_internet_capable,
            compellability_score, last_seen) VALUES (?,?,?,?,?,?)
            ON CONFLICT(mesh_id) DO UPDATE SET display_name=excluded.display_name,
            is_mix_capable=excluded.is_mix_capable, is_internet_capable=excluded.is_internet_capable,
            compellability_score=excluded.compellability_score, last_seen=excluded.last_seen
            """.trimIndent(),
        ) { ps ->
            ps.setBytes(1, peer.meshId)
            ps.setString(2, peer.displayName)
            ps.setInt(3, if (peer.isMixCapable) 1 else 0)
            ps.setInt(4, if (peer.isInternetCapable) 1 else 0)
            ps.setDouble(5, peer.compellabilityScore)
            ps.setLong(6, peer.lastSeen)
        }
        flow.value = loadAll()
        return id
    }

    override suspend fun expireOlderThan(cutoff: Long) {
        db.update("DELETE FROM $TABLE WHERE last_seen < ?") { it.setLong(1, cutoff) }
        flow.value = loadAll()
    }

    private fun loadAll(): List<PeerEntity> = load("SELECT * FROM $TABLE ORDER BY last_seen DESC")

    private fun load(sql: String): List<PeerEntity> = db.queryList(sql, map = ::read)

    private fun read(rs: ResultSet) = PeerEntity(
        id = rs.getLong("id"),
        meshId = rs.getBytes("mesh_id"),
        displayName = rs.getString("display_name"),
        isMixCapable = rs.getInt("is_mix_capable") == 1,
        isInternetCapable = rs.getInt("is_internet_capable") == 1,
        compellabilityScore = rs.getDouble("compellability_score"),
        lastSeen = rs.getLong("last_seen"),
    )

    private companion object {
        const val TABLE = DatabaseNames.TABLE_PEERS
    }
}
