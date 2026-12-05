package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult
import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PacketPaddingTest {
    @Test
    fun `padded frames are only the three bucket sizes`() {
        val rng = SecureRandom()
        val sphinx = ByteArray(SphinxLayer.WIRE_LEN) { 0x5a }
        val seen = mutableSetOf<Int>()
        repeat(64) {
            val framed = SphinxLayer.padOutgoing(sphinx, rng)
            seen += framed.size
            assertTrue(framed.size in setOf(450, 514, 578), "size=${framed.size}")
            val inner = SphinxLayer.extractSphinx(framed)
            assertNotNull(inner)
            assertContentEquals(sphinx, inner)
            assertContentEquals(sphinx, SphinxLayer.unpadIncoming(framed))
        }
        assertTrue(seen.isNotEmpty())
        assertTrue(seen.all { it == 450 || it == 514 || it == 578 })
    }

    @Test
    fun `explicit buckets are 450 514 578`() {
        val rng = SecureRandom()
        val sphinx = ByteArray(SphinxLayer.WIRE_LEN) { 0x11 }
        assertEquals(450, SphinxLayer.padOutgoing(sphinx, 0, rng).size)
        assertEquals(514, SphinxLayer.padOutgoing(sphinx, 64, rng).size)
        assertEquals(578, SphinxLayer.padOutgoing(sphinx, 128, rng).size)
    }

    @Test
    fun `non sphinx payloads pass through`() {
        val announce = ByteArray(80) { 0x22 }
        assertContentEquals(announce, SphinxLayer.padOutgoing(announce))
        assertContentEquals(announce, SphinxLayer.unpadIncoming(announce))
    }

    @Test
    fun `sphinx wrap peel survives pad unpad`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { index, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (index + 1).toByte() },
                delayBucket = index,
            )
        }
        val plaintext = "pad-roundtrip".encodeToByteArray()
        val wrapped = layer.wrap(hops, plaintext)
        assertTrue(wrapped is AppResult.Success)
        val packet = (wrapped as AppResult.Success).value
        val wire = layer.encode(packet)
        assertEquals(SphinxLayer.WIRE_LEN, wire.size)
        val framed = SphinxLayer.padOutgoing(wire, 64, SecureRandom())
        assertEquals(514, framed.size)
        val recovered = SphinxLayer.extractSphinx(framed)
        assertNotNull(recovered)
        var hopPacket = layer.decode(recovered)
        assertNotNull(hopPacket)
        var lastPayload = hopPacket!!.payload
        for ((idx, priv) in privs.withIndex()) {
            val peeled = layer.processHop(priv, hopPacket!!)
            assertTrue(peeled is AppResult.Success, "peel failed at hop $idx: $peeled")
            hopPacket = (peeled as AppResult.Success).value.packet
            lastPayload = hopPacket.payload
        }
        assertTrue(lastPayload.copyOf(plaintext.size).contentEquals(plaintext))
    }
}
