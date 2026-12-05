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

    @Test
    fun `hasSamplesFor is per-peer`() {
        val t = LoopProbeTracker()
        val a = ByteArray(16) { 3 }
        val b = ByteArray(16) { 4 }
        assertEquals(false, t.hasSamplesFor(a))
        t.record(LoopProbeResult(a, rttMs = 12L, failed = false))
        assertEquals(true, t.hasSamplesFor(a))
        assertEquals(false, t.hasSamplesFor(b))
        assertEquals(true, t.hasSamples)
    }
}
