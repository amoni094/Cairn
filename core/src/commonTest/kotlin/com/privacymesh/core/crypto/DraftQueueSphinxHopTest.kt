package com.privacymesh.core.crypto

import com.privacymesh.core.messaging.DraftQueue
import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DraftQueueSphinxHopTest {
    @Test
    fun `hop0 destination is hop1 meshId not hop0`() {
        val hop0 = ByteArray(SphinxLayer.DEST_LEN) { 0x10 }
        val hop1 = ByteArray(SphinxLayer.DEST_LEN) { 0x20 }
        val hop2 = ByteArray(SphinxLayer.DEST_LEN) { 0x30 }
        val recipient = ByteArray(SphinxLayer.DEST_LEN) { 0x40 }
        val dests = DraftQueue.sphinxHopDestinations(listOf(hop0, hop1, hop2), recipient)
        assertContentEquals(hop1, dests[0])
        assertContentEquals(hop2, dests[1])
        assertContentEquals(recipient, dests[2])
    }

    @Test
    fun `wrapped packet hop destinations follow next-hop then recipient`() {
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val meshIds = List(SphinxLayer.HOPS) { i ->
            ByteArray(SphinxLayer.DEST_LEN) { (i + 1).toByte() }
        }
        val recipient = ByteArray(SphinxLayer.DEST_LEN) { 0x7F }
        val dests = DraftQueue.sphinxHopDestinations(meshIds, recipient)
        val hops = privs.mapIndexed { i, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = dests[i],
            )
        }
        val wrapped = layer.wrap(hops, "hop dest".encodeToByteArray())
        assertTrue(wrapped is AppResult.Success)
        var packet = (wrapped as AppResult.Success).value
        val expected = listOf(meshIds[1], meshIds[2], recipient)
        val expectedHopsFromExit = listOf(3, 2, 1)
        for (i in privs.indices) {
            val peeled = layer.processHop(privs[i], packet)
            assertTrue(peeled is AppResult.Success, "peel failed at hop $i: $peeled")
            val hop = (peeled as AppResult.Success).value
            assertContentEquals(expected[i], hop.nextDestination)
            assertTrue(hop.hopsFromExit == expectedHopsFromExit[i], "hopsFromExit at $i")
            packet = hop.packet
        }
        assertTrue(packet.payload.copyOf("hop dest".encodeToByteArray().size).contentEquals("hop dest".encodeToByteArray()))
    }

    @Test
    fun `wrap then peel round-trips after NaclBridge hop0 DH`() {
        val nacl = NaclBridge()
        val layer = SphinxLayer(nacl)
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { i, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (i + 1).toByte() },
            )
        }
        val inner = "nacl wrap".encodeToByteArray()
        val wrapped = layer.wrap(hops, inner)
        assertTrue(wrapped is AppResult.Success)
        var packet = (wrapped as AppResult.Success).value
        assertEquals(SphinxLayer.WIRE_LEN, layer.encode(packet).size)
        for (i in privs.indices) {
            val peeled = layer.processHop(privs[i], packet)
            assertTrue(peeled is AppResult.Success, "peel failed at hop $i: $peeled")
            packet = (peeled as AppResult.Success).value.packet
        }
        assertTrue(packet.payload.copyOf(inner.size).contentEquals(inner))
    }
}
