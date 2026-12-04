package com.privacymesh.core.db

import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.entities.PeerEntity
import com.privacymesh.core.db.room.RoomPeer
import com.privacymesh.core.db.room.RoomPeerDao
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

internal class AndroidPeerDao(
    private val room: RoomPeerDao,
) : PeerDao {
    override fun observeAll(): Flow<List<PeerEntity>> =
        room.observeAll().map { list -> list.map { it.toCommon() } }

    override suspend fun mixCapable(): List<PeerEntity> = room.mixCapable().map { it.toCommon() }

    override suspend fun internetCapable(): List<PeerEntity> =
        room.internetCapable().map { it.toCommon() }

    override suspend fun upsert(peer: PeerEntity): Long = room.upsert(RoomPeer.from(peer))

    override suspend fun expireOlderThan(cutoff: Long) {
        room.expireOlderThan(cutoff)
    }
}
