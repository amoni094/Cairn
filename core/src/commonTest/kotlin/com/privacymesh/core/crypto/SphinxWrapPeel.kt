package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertTrue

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
        for (priv in privs) {
            val peeled = layer.processHop(priv, packet)
            assertTrue(peeled is AppResult.Success, "peel failed: $peeled")
            packet = (peeled as AppResult.Success).value.packet
            lastPayload = packet.payload
        }

        assertTrue(lastPayload.copyOf(plaintext.size).contentEquals(plaintext))
    }
}
