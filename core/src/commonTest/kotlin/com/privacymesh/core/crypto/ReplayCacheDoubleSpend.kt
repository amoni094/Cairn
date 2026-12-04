package com.privacymesh.core.crypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ReplayCacheDoubleSpend {
    @Test
    fun `remembered tag is seen as a double-spend`() = runTest {
        val cache = ReplayCache(FakeReplayTagDao())
        val tag = ByteArray(32) { 7 }
        val epoch = 1L

        cache.warmup()
        val first = cache.seen(tag, epoch)
        cache.remember(tag, epoch)
        val second = cache.seen(tag, epoch)

        assertFalse(first)
        assertTrue(second)
    }
}
