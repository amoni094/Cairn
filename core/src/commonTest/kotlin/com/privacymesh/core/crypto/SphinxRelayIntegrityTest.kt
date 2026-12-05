package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Relay hops must reject a bitflipped inner. The next-hop payload tag is
 * carried in beta and attached after peel — no zero-tag MAC skip.
 */
class SphinxRelayIntegrityTest {
    @Test
    fun `corrupt inner at hop 1 is rejected by processHop`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { index, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (index + 1).toByte() },
                delayBucket = index,
            )
        }
        val wrapped = layer.wrap(hops, "relay integrity".encodeToByteArray())
        assertTrue(wrapped is AppResult.Success)
        val hop0 = layer.processHop(privs[0], (wrapped as AppResult.Success).value)
        assertTrue(hop0 is AppResult.Success, "hop 0 peel failed: $hop0")
        val forwarded = (hop0 as AppResult.Success).value.packet
        assertEquals(SphinxLayer.PAYLOAD_TAG_LEN, (hop0.value.nextPayloadTag.size))
        val tagSlot = forwarded.payload.copyOfRange(SphinxLayer.INNER_LEN, SphinxLayer.PAYLOAD_LEN)
        assertTrue(
            tagSlot.contentEquals(hop0.value.nextPayloadTag),
            "forwarded packet must carry nextPayloadTag",
        )
        assertTrue(tagSlot.any { it != 0.toByte() }, "next hop tag must be non-zero")

        val corrupted = forwarded.payload.copyOf()
        corrupted[0] = (corrupted[0].toInt() xor 0x01).toByte()
        val hop1 = layer.processHop(privs[1], forwarded.copy(payload = corrupted))
        assertTrue(hop1 is AppResult.Failure, "hop 1 silently forwarded corrupted inner: $hop1")
        assertEquals(
            "Sphinx payload MAC mismatch",
            (hop1 as AppResult.Failure).message,
        )
    }

    @Test
    fun `honest hop 1 peel succeeds and wire length stays 448`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { index, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (index + 1).toByte() },
            )
        }
        val wrapped = layer.wrap(hops, "ok".encodeToByteArray())
        assertTrue(wrapped is AppResult.Success)
        val pkt0 = (wrapped as AppResult.Success).value
        assertEquals(448, layer.encode(pkt0).size)
        val hop0 = layer.processHop(privs[0], pkt0)
        assertTrue(hop0 is AppResult.Success, "hop 0 peel failed: $hop0")
        val hop1 = layer.processHop(privs[1], (hop0 as AppResult.Success).value.packet)
        assertTrue(hop1 is AppResult.Success, "hop 1 peel failed: $hop1")
    }
}
