package com.privacymesh.core.routing

import com.privacymesh.core.crypto.SphinxLayer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LoopProbeDispatcherTest {
    @Test
    fun `recordAck credits only hops from the pending record not the payload`() {
        val tracker = LoopProbeTracker()
        val hops = listOf(
            ByteArray(SphinxLayer.DEST_LEN) { 1 },
            ByteArray(SphinxLayer.DEST_LEN) { 2 },
            ByteArray(SphinxLayer.DEST_LEN) { 3 },
        )
        val nonce = ByteArray(LoopProbeDispatcher.NONCE_LEN) { 7 }
        val payload = nonce.copyOf()
        tracker.rememberProbe(nonce, hops, System.currentTimeMillis() - 40)
        assertTrue(LoopProbeDispatcher.isProbe(payload))
        assertTrue(LoopProbeDispatcher.recordAck(tracker, payload))
        assertTrue(tracker.hasSamplesFor(hops[0]))
        assertTrue(tracker.hasSamplesFor(hops[2]))
        assertFalse(tracker.hasSamplesFor(ByteArray(SphinxLayer.DEST_LEN) { 9 }))
        assertEquals(false, tracker.failRate(hops[0]) > 0.0)
    }

    @Test
    fun `forged ACK without pending nonce is dropped`() {
        val tracker = LoopProbeTracker()
        val hops = listOf(
            ByteArray(SphinxLayer.DEST_LEN) { 1 },
            ByteArray(SphinxLayer.DEST_LEN) { 2 },
            ByteArray(SphinxLayer.DEST_LEN) { 3 },
        )
        val payload = ByteArray(LoopProbeDispatcher.NONCE_LEN) { 9 }
        assertFalse(LoopProbeDispatcher.recordAck(tracker, payload))
        assertFalse(tracker.hasSamplesFor(hops[0]))
        assertFalse(tracker.hasSamples)
    }

    @Test
    fun `probe inner is nonce only`() {
        assertEquals(16, LoopProbeDispatcher.HEADER_LEN)
        assertEquals(0, LoopProbeDispatcher.NONCE_OFFSET)
        assertEquals(16, LoopProbeDispatcher.NONCE_LEN)
    }
}
