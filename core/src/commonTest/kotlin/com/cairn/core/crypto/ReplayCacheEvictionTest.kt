package com.cairn.core.crypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ReplayCacheEvictionTest {
    @Test
    fun `full cache fail-closes instead of evicting oldest tags`() = runTest {
        val cache = ReplayCache(FakeReplayTagDao(), maxTags = 10, evictThreshold = 8)
        cache.warmup()
        val tags = (0 until 8).map { i -> ByteArray(32) { i.toByte() } }
        tags.forEachIndexed { i, tag ->
            assertFalse(cache.checkAndRemember(tag, epoch = 1L), "insert $i should be new")
        }
        tags.forEachIndexed { i, tag ->
            assertTrue(cache.seen(tag, 1L), "oldest tag $i must remain after cache is full")
        }
        val extra = ByteArray(32) { 99 }
        assertTrue(cache.checkAndRemember(extra, 1L), "new tag must be refused when full")
        assertFalse(cache.seen(extra, 1L), "refused tag must not be stored")
        assertTrue(cache.seen(tags[0], 1L))
        assertTrue(cache.seen(tags[7], 1L))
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
