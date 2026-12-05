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
    private val bloom = BooleanArray(BLOOM_BITS)
    private var tagCount = 0
    private var saturated = false

    /**
     * Reload Bloom bits from SQLCipher. Call once after FGS boot so process
     * restart does not accept previously seen tags.
     */
    suspend fun warmup() = withContext(Dispatchers.IO) {
        mutex.withLock {
            rebuildBloom()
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
     * Called from KeyManager rotation listeners (identity or mix-epoch rotation).
     */
    suspend fun wipeOnKeyRotation() = withContext(Dispatchers.IO) {
        mutex.withLock {
            dao.wipeAll()
            saturated = false
            rebuildBloom()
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

    private suspend fun rebuildBloom() {
        bloom.fill(false)
        val tags = dao.allTags()
        tags.forEach { bloomInsert(it) }
        tagCount = tags.size
    }

    private fun bloomMaybe(tag: ByteArray): Boolean {
        return bloom[bloomBit1(tag)] && bloom[bloomBit2(tag)]
    }

    private fun bloomInsert(tag: ByteArray) {
        bloom[bloomBit1(tag)] = true
        bloom[bloomBit2(tag)] = true
    }

    private fun bloomBit1(tag: ByteArray): Int {
        val h = HkdfSha256.hmacSha256(BLOOM_K1, tag)
        return ((h[0].toInt() and 0xFF) or ((h[1].toInt() and 0xFF) shl 8)) % BLOOM_BITS
    }

    private fun bloomBit2(tag: ByteArray): Int {
        val h = HkdfSha256.hmacSha256(BLOOM_K2, tag)
        return ((h[0].toInt() and 0xFF) or ((h[1].toInt() and 0xFF) shl 8)) % BLOOM_BITS
    }

    companion object {
        private const val TAG = "ReplayCache"
        private const val BLOOM_BITS = 1 shl 16
        private const val MAX_REPLAY_TAGS = 500_000
        private val BLOOM_K1 = HkdfSha256.derive(
            ByteArray(32) { 0x01 }, "replay-bloom-k1", 32,
        )
        private val BLOOM_K2 = HkdfSha256.derive(
            ByteArray(32) { 0x02 }, "replay-bloom-k2", 32,
        )
    }
}
