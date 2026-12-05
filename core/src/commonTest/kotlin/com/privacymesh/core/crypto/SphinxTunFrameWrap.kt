package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Chunked TUN-frame wrap: a payload larger than [SphinxLayer.PAYLOAD_LEN] is
 * sliced, each slice wrapped, encoded, decoded, and hop-0 peeled.
 */
class SphinxTunFrameWrap {
    @Test
    fun `chunked tun frame wrap peels hop 0 without gamma mismatch`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { index, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (index + 1).toByte() },
                delayBucket = 0,
            )
        }
        val payload = ByteArray(400) { i -> (i and 0xFF).toByte() }
        val slices = payload.toList().chunked(SphinxLayer.PAYLOAD_LEN).map { it.toByteArray() }
        assertEquals(2, slices.size)

        for (slice in slices) {
            val wrapped = layer.wrap(hops, slice)
            assertTrue(wrapped is AppResult.Success, "wrap failed: $wrapped")
            val packet = (wrapped as AppResult.Success).value
            val wire = layer.encode(packet)
            assertEquals(SphinxLayer.WIRE_LEN, wire.size)
            val decoded = layer.decode(wire)
            assertNotNull(decoded)
            val peeled = layer.processHop(privs[0], decoded)
            assertTrue(
                peeled is AppResult.Success,
                "peel hop 0 failed: $peeled",
            )
        }
    }
}
