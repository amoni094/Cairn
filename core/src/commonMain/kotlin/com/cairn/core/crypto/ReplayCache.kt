package com.cairn.core.crypto

import javax.inject.Inject
import javax.inject.Singleton

import com.cairn.core.db.dao.ReplayTagDao
import com.cairn.core.db.entities.ReplayTagEntity
import com.cairn.core.util.SecureLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * SQLCipher-backed replay tags with an in-memory Bloom for the fast path.
 * Persistent across process restarts. When the store reaches [evictThreshold],
 * new tags are refused (fail-closed) so oldest tags cannot be reused for replay.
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
            failClosedIfFull()
        }
    }

    /** True if [tag] is already stored in any epoch. [epoch] is unused for membership. */
    suspend fun seen(tag: ByteArray, epoch: Long): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (!bloomMaybe(tag)) return@withLock false
            dao.count(tag) > 0
        }
    }

    /** Persist [tag] for [epoch] and set Bloom bits. No-op when the cache is full. */
    suspend fun remember(tag: ByteArray, epoch: Long) = withContext(Dispatchers.IO) {
        mutex.withLock {
            record(tag, epoch)
        }
    }

    /**
     * True if peel must drop: [tag] was already recorded, or the cache is full
     * and cannot accept a new tag. False only when [tag] was newly stored.
     */
    suspend fun checkAndRemember(tag: ByteArray, epoch: Long): Boolean = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (bloomMaybe(tag) && dao.count(tag) > 0) {
                return@withLock true
            }
            if (!record(tag, epoch)) {
                return@withLock true
            }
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

    /** @return false if [tag] was not stored (full or ignored duplicate). */
    private suspend fun record(tag: ByteArray, epoch: Long): Boolean {
        if (failClosedIfFull()) return false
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
            failClosedIfFull()
            return true
        }
        return false
    }

    /**
     * True when the cache must refuse new tags. Never evicts — eviction re-enables replays.
     *
     * An attacker who wraps 400k unique valid onions causes inbound blackout until the next mix
     * key rotation (~4h). The correct fix is time-windowed tag expiry rather than capacity-based;
     * this is a known limitation tracked for a future release.
     */
    private fun failClosedIfFull(): Boolean {
        if (tagCount < evictThreshold && tagCount < maxTags) return false
        SecureLog.w(TAG, "replay cache full (count=$tagCount); refusing new tags")
        return true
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
