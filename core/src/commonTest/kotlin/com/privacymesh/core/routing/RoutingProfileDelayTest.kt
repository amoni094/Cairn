package com.privacymesh.core.routing

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RoutingProfileDelayTest {
    @Test
    fun `sampleDelayBucket is mostly non-zero when loopixMu is 0_2`() {
        val samples = List(500) { RoutingProfile.MAX_PRIVACY.sampleDelayBucket() }
        val nonzero = samples.count { it > 0 }
        assertTrue(nonzero >= 400, "expected >=400/500 non-zero buckets, got $nonzero")
    }

    @Test
    fun `sampleDelayBucket is always zero when loopixMu is 0`() {
        repeat(50) {
            assertEquals(0, RoutingProfile.BALANCED.sampleDelayBucket())
        }
    }

    @Test
    fun `delayMsForBucket 10 is 5000ms`() {
        assertEquals(0L, RoutingProfile.MAX_PRIVACY.delayMsForBucket(0))
        assertEquals(5_000L, RoutingProfile.MAX_PRIVACY.delayMsForBucket(10))
        assertEquals(30_000L, RoutingProfile.MAX_PRIVACY.delayMsForBucket(255))
    }
}
