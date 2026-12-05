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
        val payload = probePayload(
            nonce = nonce,
            sentAt = System.currentTimeMillis() - 40,
            hops = hops,
        )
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
        val payload = probePayload(
            nonce = ByteArray(LoopProbeDispatcher.NONCE_LEN) { 9 },
            sentAt = 0L,
            hops = hops,
        )
        assertFalse(LoopProbeDispatcher.recordAck(tracker, payload))
        assertFalse(tracker.hasSamplesFor(hops[0]))
        assertFalse(tracker.hasSamples)
    }
}

internal fun probePayload(
    nonce: ByteArray,
    sentAt: Long,
    hops: List<ByteArray>,
): ByteArray {
    val payload = ByteArray(
        LoopProbeDispatcher.HEADER_LEN + SphinxLayer.HOPS * SphinxLayer.DEST_LEN,
    )
    payload[0] = LoopProbeDispatcher.MAGIC_0
    payload[1] = LoopProbeDispatcher.MAGIC_1
    nonce.copyInto(payload, LoopProbeDispatcher.NONCE_OFFSET)
    LoopProbeDispatcher.writeLongBe(payload, LoopProbeDispatcher.TIMESTAMP_OFFSET, sentAt)
    hops.forEachIndexed { i, id ->
        id.copyInto(payload, LoopProbeDispatcher.HEADER_LEN + i * SphinxLayer.DEST_LEN)
    }
    return payload
}
