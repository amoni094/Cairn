package com.privacymesh.core.crypto

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.db.entities.ReplayTagEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * SQLCipher-backed replay tags with an in-memory Bloom for the fast path.
 * Persistent across process restarts. Wiped only on key rotation, never
 * independently. Tag comparison is constant-time.
 */
@Singleton
class ReplayCache @Inject constructor(
    private val dao: ReplayTagDao,
) {
    private val mutex = Mutex()
    private val bloom = BooleanArray(BLOOM_M)

    /**
     * Reload Bloom bits from SQLCipher. Call once after FGS boot so process
     * restart does not accept previously seen tags.
     */
    suspend fun warmup() = withContext(Dispatchers.IO) {
        mutex.withLock {
            bloom.fill(false)
            dao.allHashes().forEach { bloomInsert(it) }
            // Keep yesterday + today; epoch is TTL metadata, not a membership boundary.
            val today = epochDay()
            dao.pruneOlderThan(today - 1)
            bloom.fill(false)
            dao.allHashes().forEach { bloomInsert(it) }
        }
    }

    /** True if [tag] is already stored in any epoch. [epoch] is unused for membership. */
    suspend fun seen(tag: ByteArray, epoch: Long): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (!bloomMaybe(tag)) return@withLock false
            dao.count(tag) > 0
        }
    }

    /** Persist [tag] for [epoch] and set Bloom bits. */
    suspend fun remember(tag: ByteArray, epoch: Long) = withContext(Dispatchers.IO) {
        mutex.withLock {
            record(tag, epoch)
        }
    }

    /** True if [tag] was already recorded in any epoch. Records it otherwise. Atomic under [mutex]. */
    suspend fun checkAndRemember(tag: ByteArray, epoch: Long): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (bloomMaybe(tag) && dao.count(tag) > 0) {
                return@withLock true
            }
            record(tag, epoch)
            false
        }
    }

    /**
     * Only [KeyManager.rotateIdentity] may call this.
     */
    suspend fun wipeOnKeyRotation() = withContext(Dispatchers.IO) {
        mutex.withLock {
            bloom.fill(false)
            dao.wipeAll()
        }
    }

    /** Drop persisted tags with epoch strictly less than [epoch]. Bloom is not rebuilt. */
    suspend fun dropEpochsBefore(epoch: Long) = withContext(Dispatchers.IO) {
        mutex.withLock { dao.deleteOlderThan(epoch) }
    }

    private suspend fun record(tag: ByteArray, epoch: Long) {
        bloomInsert(tag)
        dao.insert(
            ReplayTagEntity(
                tagHash = tag.copyOf(),
                epoch = epoch,
                insertedAt = System.currentTimeMillis(),
            ),
        )
    }

    private fun bloomMaybe(tag: ByteArray): Boolean {
        val (h1, h2, h3) = hashes(tag)
        return bloom[h1] && bloom[h2] && bloom[h3]
    }

    private fun bloomInsert(tag: ByteArray) {
        val (h1, h2, h3) = hashes(tag)
        bloom[h1] = true
        bloom[h2] = true
        bloom[h3] = true
    }

    private fun hashes(tag: ByteArray): Triple<Int, Int, Int> {
        var a = FNV_OFFSET_BASIS
        var b = FNV_PRIME
        for (byte in tag) {
            a = a xor (byte.toInt() and 0xFF)
            a *= b
        }
        val h1 = (a ushr 1).mod(BLOOM_M)
        val h2 = (a ushr 8).mod(BLOOM_M)
        val h3 = (a ushr 16).mod(BLOOM_M)
        return Triple(h1, h2, h3)
    }

    private fun epochDay(): Long = System.currentTimeMillis() / 86_400_000L

    companion object {
        private const val BLOOM_M = 1 shl 16
        /** FNV-1a offset basis 0x811C9DC5 as a signed Int. */
        private const val FNV_OFFSET_BASIS = -2128831035
        private const val FNV_PRIME = 0x01000193
    }
}
