package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SphinxNoPositionLeakTest {
    @Test
    fun `peeled hop records have no 1 2 3 position field`() {
        assertEquals(49, SphinxLayer.BLOCK_LEN)
        assertEquals(448, SphinxLayer.WIRE_LEN)
        assertEquals(
            SphinxLayer.DEST_LEN + SphinxLayer.GAMMA_LEN + 1 + SphinxLayer.PAYLOAD_TAG_LEN,
            SphinxLayer.BLOCK_LEN,
        )
        val layer = SphinxLayer()
        val privs = List(SphinxLayer.HOPS) { Curve25519.generatePrivate() }
        val hops = privs.mapIndexed { i, priv ->
            SphinxLayer.MixHop(
                publicKey = Curve25519.publicFromPrivate(priv),
                destinationHash = ByteArray(SphinxLayer.DEST_LEN) { (i + 1).toByte() },
                delayBucket = 0,
            )
        }
        val wrapped = layer.wrap(hops, "no pos".encodeToByteArray())
        assertTrue(wrapped is AppResult.Success)
        var packet = (wrapped as AppResult.Success).value
        for (i in privs.indices) {
            val peeled = layer.processHop(privs[i], packet)
            assertTrue(peeled is AppResult.Success, "peel $i: $peeled")
            val hop = (peeled as AppResult.Success).value
            assertEquals(SphinxLayer.BLOCK_LEN, hop.hopRecord.size)
            assertEquals(0, hop.delayBucket)
            assertEquals(hop.delayBucket.toByte(), hop.hopRecord[32])
            val rest = hop.hopRecord.copyOfRange(33, SphinxLayer.BLOCK_LEN)
            assertEquals(16, rest.size)
            assertContentEquals(hop.nextPayloadTag, rest)
            for (pos in 1..3) {
                assertFalse(
                    rest.contentEquals(ByteArray(16) { if (it == 0) pos.toByte() else 0 }),
                )
            }
            assertEquals(i == SphinxLayer.HOPS - 1, hop.isExit)
            packet = hop.packet
        }
    }
}
