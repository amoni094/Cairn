package com.privacymesh.core.db.dao

import com.privacymesh.core.db.entities.PeerEntity
import kotlinx.coroutines.flow.Flow

/** Persistence for announced peers. */
interface PeerDao {
    fun observeAll(): Flow<List<PeerEntity>>
    suspend fun mixCapable(): List<PeerEntity>
    suspend fun internetCapable(): List<PeerEntity>
    suspend fun upsert(peer: PeerEntity): Long
    suspend fun expireOlderThan(cutoff: Long)
}
