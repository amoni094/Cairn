package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * TUN-frame wrap: a payload larger than [SphinxLayer.DEST_COVERED_LEN] is
 * sliced, each slice wrapped, encoded, decoded, and hop-0 peeled.
 * Oversized inners are rejected (dest-MAC occupies the last 16 inner bytes).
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
        val slices = payload.toList().chunked(SphinxLayer.DEST_COVERED_LEN).map { it.toByteArray() }
        assertEquals(3, slices.size)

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

    @Test
    fun `wrap rejects inner larger than dest-covered length`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { index, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (index + 1).toByte() },
                delayBucket = 0,
            )
        }
        val tooBig = ByteArray(SphinxLayer.DEST_COVERED_LEN + 1)
        val wrapped = layer.wrap(hops, tooBig)
        assertTrue(wrapped is AppResult.Failure, "wrap accepted dest-MAC overflow: $wrapped")
    }

    @Test
    fun `same hop wrap uses independent ephemerals`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { index, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (index + 1).toByte() },
                delayBucket = 0,
            )
        }
        val payload = ByteArray(32) { it.toByte() }
        val first = layer.wrap(hops, payload)
        val second = layer.wrap(hops, payload)
        assertTrue(first is AppResult.Success, "first wrap failed: $first")
        assertTrue(second is AppResult.Success, "second wrap failed: $second")
        val alpha = (first as AppResult.Success).value.alpha
        val alpha2 = (second as AppResult.Success).value.alpha
        assertFalse(alpha.contentEquals(alpha2), "wrap reused ephemeral alpha")
    }

    @Test
    fun `checkAndRemember rejects same tag across epochs`() = runTest {
        val cache = ReplayCache(FakeReplayTagDao())
        val tag = ByteArray(32) { 9 }
        cache.warmup()
        val first = cache.checkAndRemember(tag, epoch = 1)
        val second = cache.checkAndRemember(tag, epoch = 2)
        assertFalse(first)
        assertTrue(second)
    }
}
