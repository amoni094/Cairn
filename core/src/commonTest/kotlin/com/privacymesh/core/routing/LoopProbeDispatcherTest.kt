package com.privacymesh.core.routing

import com.privacymesh.core.crypto.SphinxLayer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LoopProbeDispatcherTest {
    @Test
    fun `recordAck credits only hops encoded in the payload`() {
        val tracker = LoopProbeTracker()
        val hops = listOf(
            ByteArray(SphinxLayer.DEST_LEN) { 1 },
            ByteArray(SphinxLayer.DEST_LEN) { 2 },
            ByteArray(SphinxLayer.DEST_LEN) { 3 },
        )
        val payload = ByteArray(
            LoopProbeDispatcher.HEADER_LEN + SphinxLayer.HOPS * SphinxLayer.DEST_LEN,
        )
        payload[0] = LoopProbeDispatcher.MAGIC_0
        payload[1] = LoopProbeDispatcher.MAGIC_1
        writeLongBe(payload, LoopProbeDispatcher.TIMESTAMP_OFFSET, System.currentTimeMillis() - 40)
        hops.forEachIndexed { i, id ->
            id.copyInto(payload, LoopProbeDispatcher.HEADER_LEN + i * SphinxLayer.DEST_LEN)
        }
        assertTrue(LoopProbeDispatcher.isProbe(payload))
        LoopProbeDispatcher.recordAck(tracker, payload)
        assertTrue(tracker.hasSamplesFor(hops[0]))
        assertTrue(tracker.hasSamplesFor(hops[2]))
        assertFalse(tracker.hasSamplesFor(ByteArray(SphinxLayer.DEST_LEN) { 9 }))
        assertEquals(false, tracker.failRate(hops[0]) > 0.0)
    }

    private fun writeLongBe(buf: ByteArray, offset: Int, value: Long) {
        var v = value
        for (i in 7 downTo 0) {
            buf[offset + i] = (v and 0xFF).toByte()
            v = v ushr 8
        }
    }
}
