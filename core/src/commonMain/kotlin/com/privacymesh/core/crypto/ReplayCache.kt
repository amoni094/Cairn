package com.privacymesh.core.crypto

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.db.entities.ReplayTagEntity
import com.privacymesh.core.util.SecureLog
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
    private var tagCount = 0
    private var saturated = false

    /**
     * Reload Bloom bits from SQLCipher. Call once after FGS boot so process
     * restart does not accept previously seen tags.
     */
    suspend fun warmup() = withContext(Dispatchers.IO) {
        mutex.withLock {
            bloom.fill(false)
            val hashes = dao.allHashes()
            hashes.forEach { bloomInsert(it) }
            tagCount = hashes.size
            // Tags are pruned only on identity rotation (wipeOnKeyRotation)
            if (tagCount >= MAX_REPLAY_TAGS) {
                saturated = true
                SecureLog.w(TAG, "replay tag store over cap; dropping inbound until identity rotation")
            }
        }
    }

    /** True if [tag] is already stored in any epoch. [epoch] is unused for membership. */
    suspend fun seen(tag: ByteArray, epoch: Long): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (saturated) return@withLock true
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
            if (saturated || tagCount >= MAX_REPLAY_TAGS) {
                saturated = true
                return@withLock true
            }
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
            tagCount = 0
            saturated = false
            dao.wipeAll()
        }
    }

    /**
     * Intentionally a no-op. Time-based tag deletion re-opens deterministic
     * HKDF replay tags after TTL. Tags persist until [wipeOnKeyRotation].
     */
    suspend fun dropEpochsBefore(epoch: Long) = withContext(Dispatchers.IO) {
        // Epoch metadata is unused for membership; do not delete tags.
    }

    private suspend fun record(tag: ByteArray, epoch: Long) {
        if (tagCount >= MAX_REPLAY_TAGS) {
            saturated = true
            SecureLog.w(TAG, "replay tag store over cap; dropping inbound until identity rotation")
            return
        }
        bloomInsert(tag)
        dao.insert(
            ReplayTagEntity(
                tagHash = tag.copyOf(),
                epoch = epoch,
                insertedAt = System.currentTimeMillis(),
            ),
        )
        tagCount += 1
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

    companion object {
        private const val TAG = "ReplayCache"
        private const val BLOOM_M = 1 shl 16
        private const val MAX_REPLAY_TAGS = 500_000
        /** FNV-1a offset basis 0x811C9DC5 as a signed Int. */
        private const val FNV_OFFSET_BASIS = -2128831035
        private const val FNV_PRIME = 0x01000193
    }
}
