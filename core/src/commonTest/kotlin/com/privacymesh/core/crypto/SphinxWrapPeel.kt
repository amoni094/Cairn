package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Sphinx round-trip test: wrap 3 hops, peel each hop in order, verify plaintext survives.
 */
class SphinxWrapPeel {
    @Test
    fun `sphinx wrap then peel round-trips plaintext`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { index, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (index + 1).toByte() },
                delayBucket = index,
            )
        }
        val plaintext = "inner sphinx payload".encodeToByteArray()

        val wrapped = layer.wrap(hops, plaintext)
        assertTrue(wrapped is AppResult.Success)
        var packet = (wrapped as AppResult.Success).value
        var lastPayload = packet.payload

        for ((idx, priv) in privs.withIndex()) {
            val peeled = layer.processHop(priv, packet)
            assertTrue(peeled is AppResult.Success, "peel failed at hop $idx: $peeled")
            packet = (peeled as AppResult.Success).value.packet
            lastPayload = packet.payload
        }

        assertTrue(lastPayload.copyOf(plaintext.size).contentEquals(plaintext))
    }

    @Test
    fun `corrupt payload is rejected by payload MAC at last hop`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { index, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (index + 1).toByte() },
                delayBucket = index,
            )
        }
        val plaintext = "inner sphinx payload".encodeToByteArray()
        val wrapped = layer.wrap(hops, plaintext)
        assertTrue(wrapped is AppResult.Success)
        var packet = (wrapped as AppResult.Success).value
        for (idx in 0 until privs.lastIndex) {
            val peeled = layer.processHop(privs[idx], packet)
            assertTrue(peeled is AppResult.Success, "peel failed at hop $idx: $peeled")
            packet = (peeled as AppResult.Success).value.packet
        }
        val corrupted = packet.payload.copyOf()
        corrupted[0] = (corrupted[0].toInt() xor 0x01).toByte()
        val bad = packet.copy(payload = corrupted)
        val last = layer.processHop(privs.last(), bad)
        assertTrue(last is AppResult.Failure, "last hop accepted bitflipped payload: $last")
        assertEquals(
            "Sphinx payload MAC mismatch",
            (last as AppResult.Failure).message,
        )
    }

    @Test
    fun `all-zero payload tag is rejected at last hop`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { index, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (index + 1).toByte() },
                delayBucket = index,
            )
        }
        val wrapped = layer.wrap(hops, "inner sphinx payload".encodeToByteArray())
        assertTrue(wrapped is AppResult.Success)
        var packet = (wrapped as AppResult.Success).value
        for (idx in 0 until privs.lastIndex) {
            val peeled = layer.processHop(privs[idx], packet)
            assertTrue(peeled is AppResult.Success, "peel failed at hop $idx: $peeled")
            packet = (peeled as AppResult.Success).value.packet
        }
        val zeroed = packet.payload.copyOf()
        val tagStart = SphinxLayer.INNER_LEN - SphinxLayer.PAYLOAD_TAG_LEN
        for (i in tagStart until SphinxLayer.INNER_LEN) {
            zeroed[i] = 0
        }
        val last = layer.processHop(privs.last(), packet.copy(payload = zeroed))
        assertTrue(last is AppResult.Failure, "last hop accepted all-zero dest MAC: $last")
    }
}
