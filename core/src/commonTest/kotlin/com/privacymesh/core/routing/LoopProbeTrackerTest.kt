package com.privacymesh.core.routing

import kotlin.test.Test
import kotlin.test.assertEquals

class LoopProbeTrackerTest {

    @Test
    fun `defaults when no samples`() {
        val t = LoopProbeTracker()
        val id = ByteArray(16) { 1 }
        assertEquals(0.0, t.failRate(id))
        assertEquals(LoopProbeTracker.DEFAULT_RTT_MS, t.rttP99Ms(id))
    }

    @Test
    fun `failRate and p99 from recorded samples`() {
        val t = LoopProbeTracker()
        val id = ByteArray(16) { 2 }
        repeat(99) {
            t.record(LoopProbeResult(id, rttMs = 10L, failed = false))
        }
        t.record(LoopProbeResult(id, rttMs = 200L, failed = true))
        assertEquals(0.01, t.failRate(id), absoluteTolerance = 1e-9)
        // 99th percentile of 100 samples uses index 98 (nearest-rank);
        // the single 200ms sample sits at index 99.
        assertEquals(10L, t.rttP99Ms(id))
    }
}
