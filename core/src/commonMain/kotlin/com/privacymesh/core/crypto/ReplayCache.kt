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
 * Persistent across process restarts. When the store nears [MAX_REPLAY_TAGS],
 * oldest tags are evicted instead of fail-closing all inbound.
 */
@Singleton
class ReplayCache(
    private val dao: ReplayTagDao,
    private val maxTags: Int = MAX_REPLAY_TAGS,
    private val evictThreshold: Int = EVICT_THRESHOLD,
) {
    @Inject constructor(dao: ReplayTagDao) : this(dao, MAX_REPLAY_TAGS, EVICT_THRESHOLD)

    private val mutex = Mutex()
    private val bloom = BooleanArray(BLOOM_BITS)
    private var tagCount = 0

    /**
     * Reload Bloom bits from SQLCipher. Call once after FGS boot so process
     * restart does not accept previously seen tags.
     */
    suspend fun warmup() = withContext(Dispatchers.IO) {
        mutex.withLock {
            rebuildBloom()
            evictIfNeeded()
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
     * Called from KeyManager rotation listeners (identity or mix-epoch rotation).
     */
    suspend fun wipeOnKeyRotation() = withContext(Dispatchers.IO) {
        mutex.withLock {
            dao.wipeAll()
            rebuildBloom()
        }
    }

    private suspend fun record(tag: ByteArray, epoch: Long) {
        bloomInsert(tag)
        val result = dao.insert(
            ReplayTagEntity(
                tagHash = tag.copyOf(),
                epoch = epoch,
                insertedAt = System.currentTimeMillis(),
            ),
        )
        // Room IGNORE → -1; JDBC INSERT OR IGNORE → 0 when the row already exists.
        if (result > 0L) {
            tagCount += 1
            evictIfNeeded()
        }
    }

    private suspend fun evictIfNeeded() {
        if (tagCount < evictThreshold) return
        val keep = (maxTags / 2).coerceAtLeast(1)
        val drop = (tagCount - keep).coerceAtLeast(0)
        if (drop <= 0) return
        dao.deleteOldest(drop)
        rebuildBloom()
        SecureLog.w(TAG, "evicted oldest replay tags; remaining=$tagCount")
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
        internal const val MAX_REPLAY_TAGS = 500_000
        internal const val EVICT_THRESHOLD = 400_000
        private val BLOOM_K1 = HkdfSha256.derive(
            ByteArray(32) { 0x01 }, "replay-bloom-k1", 32,
        )
        private val BLOOM_K2 = HkdfSha256.derive(
            ByteArray(32) { 0x02 }, "replay-bloom-k2", 32,
        )
    }
}
