package com.privacymesh.core.crypto

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.db.entities.ReplayTagEntity
import com.privacymesh.core.util.constantTimeEquals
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
        }
    }

    suspend fun seen(tag: ByteArray, epoch: Long): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (!bloomMaybe(tag)) return@withLock false
            val rows = dao.tagsForEpoch(epoch)
            rows.any { it.constantTimeEquals(tag) }
        }
    }

    suspend fun remember(tag: ByteArray, epoch: Long) = withContext(Dispatchers.IO) {
        mutex.withLock {
            bloomInsert(tag)
            dao.insert(
                ReplayTagEntity(
                    tagHash = tag.copyOf(),
                    epoch = epoch,
                    insertedAt = System.currentTimeMillis(),
                ),
            )
            Unit
        }
    }

    /** True if [tag] was already recorded. Records it otherwise. Atomic under [mutex]. */
    suspend fun checkAndRemember(tag: ByteArray, epoch: Long): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (bloomMaybe(tag) && dao.tagsForEpoch(epoch).any { it.constantTimeEquals(tag) }) {
                return@withLock true
            }
            bloomInsert(tag)
            dao.insert(
                ReplayTagEntity(
                    tagHash = tag.copyOf(),
                    epoch = epoch,
                    insertedAt = System.currentTimeMillis(),
                ),
            )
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

    suspend fun dropEpochsBefore(epoch: Long) = withContext(Dispatchers.IO) {
        mutex.withLock { dao.deleteOlderThan(epoch) }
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
        var a = 0x811C9DC5.toInt()
        var b = 0x01000193
        for (byte in tag) {
            a = a xor (byte.toInt() and 0xFF)
            a *= b
        }
        val h1 = (a ushr 1).mod(BLOOM_M)
        val h2 = (a ushr 8).mod(BLOOM_M)
        val h3 = (a ushr 16).mod(BLOOM_M)
        return Triple(h1, h2, h3)
    }

    companion object {
        private const val BLOOM_M = 1 shl 16
    }
}
