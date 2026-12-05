package com.privacymesh.core.db

import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.entities.ConversationEntity
import com.privacymesh.core.routing.RoutingProfile
import java.sql.ResultSet
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal class JvmConversationDao(
    private val db: JvmDatabase,
) : ConversationDao {
    private val flow = MutableStateFlow(loadAll())

    override fun observeAll(): Flow<List<ConversationEntity>> = flow.asStateFlow()

    override suspend fun get(id: Long): ConversationEntity? =
        db.queryOne("SELECT * FROM $TABLE WHERE id = ?", { it.setLong(1, id) }, ::read)

    override suspend fun byPeer(peerMeshId: ByteArray): ConversationEntity? =
        db.queryOne("SELECT * FROM $TABLE WHERE peer_mesh_id = ?", { it.setBytes(1, peerMeshId) }, ::read)

    override suspend fun byIdentityX25519(identityX25519: ByteArray): ConversationEntity? =
        db.queryOne("SELECT * FROM $TABLE WHERE identity_x25519 = ?", { it.setBytes(1, identityX25519) }, ::read)

    override suspend fun upsert(entity: ConversationEntity): Long {
        val existing = byPeer(entity.peerMeshId)
        val id = if (existing != null) {
            db.update(
                """
                UPDATE $TABLE SET display_name=?, last_message_time=?, profile_override=?,
                peer_x25519_public_key=? WHERE id=?
                """.trimIndent(),
            ) { ps ->
                ps.setString(1, entity.displayName)
                ps.setLong(2, entity.lastMessageTime)
                ps.setString(3, entity.profileOverride?.name)
                ps.setBytes(4, entity.peerX25519PublicKey)
                ps.setLong(5, existing.id)
            }
            existing.id
        } else {
            db.insert(
                """
                INSERT INTO $TABLE(peer_mesh_id, display_name, last_message_time,
                profile_override, peer_x25519_public_key) VALUES (?,?,?,?,?)
                """.trimIndent(),
            ) { ps ->
                ps.setBytes(1, entity.peerMeshId)
                ps.setString(2, entity.displayName)
                ps.setLong(3, entity.lastMessageTime)
                ps.setString(4, entity.profileOverride?.name)
                ps.setBytes(5, entity.peerX25519PublicKey)
            }
        }
        flow.value = loadAll()
        return id
    }

    override suspend fun update(entity: ConversationEntity) {
        upsert(entity)
    }

    private fun loadAll(): List<ConversationEntity> =
        db.queryList("SELECT * FROM $TABLE ORDER BY last_message_time DESC", map = ::read)

    private fun read(rs: ResultSet) = ConversationEntity(
        id = rs.getLong("id"),
        peerMeshId = rs.getBytes("peer_mesh_id"),
        displayName = rs.getString("display_name"),
        lastMessageTime = rs.getLong("last_message_time"),
        profileOverride = rs.getString("profile_override")?.let { RoutingProfile.valueOf(it) },
        peerX25519PublicKey = rs.getBytes("peer_x25519_public_key"),
        identityX25519 = runCatching { rs.getBytes("identity_x25519") }.getOrNull(),
        routingMeshId = runCatching { rs.getBytes("routing_mesh_id") }.getOrNull(),
        signPublicKey = runCatching { rs.getBytes("sign_public_key") }.getOrNull(),
    )

    private companion object {
        const val TABLE = DatabaseNames.TABLE_CONVERSATIONS
    }
}
