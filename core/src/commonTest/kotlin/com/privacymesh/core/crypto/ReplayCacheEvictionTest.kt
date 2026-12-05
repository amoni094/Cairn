package com.privacymesh.core.crypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ReplayCacheEvictionTest {
    @Test
    fun `oldest tags are evicted instead of fail-closing inbound`() = runTest {
        val cache = ReplayCache(FakeReplayTagDao(), maxTags = 10, evictThreshold = 8)
        cache.warmup()
        val tags = (0 until 8).map { i -> ByteArray(32) { i.toByte() } }
        tags.forEachIndexed { i, tag ->
            assertFalse(cache.checkAndRemember(tag, epoch = 1L), "insert $i should be new")
        }
        // After 8 inserts, drop to keep=5. Oldest 3 gone; newest remain.
        assertFalse(cache.seen(tags[0], 1L))
        assertFalse(cache.seen(tags[1], 1L))
        assertFalse(cache.seen(tags[2], 1L))
        assertTrue(cache.seen(tags[7], 1L))
        assertTrue(cache.seen(tags[5], 1L))
        val extra = ByteArray(32) { 99 }
        assertFalse(cache.checkAndRemember(extra, 1L))
        assertTrue(cache.seen(extra, 1L))
    }

    @Test
    fun `duplicate insert does not inflate tagCount toward eviction`() = runTest {
        val cache = ReplayCache(FakeReplayTagDao(), maxTags = 10, evictThreshold = 4)
        cache.warmup()
        val tags = (0 until 3).map { i -> ByteArray(32) { i.toByte() } }
        tags.forEach { tag ->
            assertFalse(cache.checkAndRemember(tag, epoch = 1L))
        }
        repeat(20) {
            assertTrue(cache.checkAndRemember(tags[0], epoch = 1L))
        }
        assertTrue(cache.seen(tags[0], 1L))
        assertTrue(cache.seen(tags[1], 1L))
        assertTrue(cache.seen(tags[2], 1L))
    }
}
