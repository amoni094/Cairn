package com.privacymesh.core.routing

import com.privacymesh.core.crypto.SphinxLayer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LoopProbeNonceTest {
    @Test
    fun `correct nonce records local RTT - wrong nonce replay and stale RTT are dropped`() {
        val tracker = LoopProbeTracker()
        val hops = listOf(
            ByteArray(SphinxLayer.DEST_LEN) { 1 },
            ByteArray(SphinxLayer.DEST_LEN) { 2 },
            ByteArray(SphinxLayer.DEST_LEN) { 3 },
        )
        val nonce = ByteArray(LoopProbeDispatcher.NONCE_LEN) { 0xA5.toByte() }
        val sentAt = System.currentTimeMillis() - 40
        tracker.rememberProbe(nonce, hops, sentAt)
        val payload = probePayload(nonce = nonce, sentAt = 0L, hops = hops)

        assertTrue(tracker.recordAck(payload))
        assertTrue(tracker.hasSamplesFor(hops[0]))
        val rtt = tracker.rttP99Ms(hops[0])
        assertTrue(rtt in 1L..1_000L, "RTT must come from local sentAt, not payload timestamp=0 (rtt=$rtt)")
        assertEquals(0.0, tracker.failRate(hops[0]))

        val wrong = nonce.copyOf().also { it[0] = (it[0] + 1).toByte() }
        val wrongPayload = probePayload(nonce = wrong, sentAt = System.currentTimeMillis(), hops = hops)
        assertFalse(tracker.recordAck(wrongPayload))
        assertEquals(0.0, tracker.failRate(hops[0]))

        assertFalse(tracker.recordAck(payload))
        assertEquals(0.0, tracker.failRate(hops[0]))

        val staleNonce = ByteArray(LoopProbeDispatcher.NONCE_LEN) { 0x11 }
        val staleHops = listOf(
            ByteArray(SphinxLayer.DEST_LEN) { 4 },
            ByteArray(SphinxLayer.DEST_LEN) { 5 },
            ByteArray(SphinxLayer.DEST_LEN) { 6 },
        )
        tracker.rememberProbe(
            staleNonce,
            staleHops,
            System.currentTimeMillis() - (LoopProbeTracker.ACK_TIMEOUT_MS + 1_000L),
        )
        val stalePayload = probePayload(
            nonce = staleNonce,
            sentAt = System.currentTimeMillis(),
            hops = staleHops,
        )
        assertFalse(tracker.recordAck(stalePayload))
        assertTrue(tracker.hasSamplesFor(staleHops[0]))
        assertEquals(1.0, tracker.failRate(staleHops[0]))
        assertEquals(0L, tracker.rttP99Ms(staleHops[0]))
        assertFalse(tracker.rttP99Ms(staleHops[0]) > LoopProbeTracker.ACK_TIMEOUT_MS)
    }
}
