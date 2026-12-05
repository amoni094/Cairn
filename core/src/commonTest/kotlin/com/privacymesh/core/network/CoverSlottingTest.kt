package com.privacymesh.core.network

import com.privacymesh.core.crypto.NaclBridge
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.routing.BearerType
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

class CoverSlottingTest {
    @Test
    fun `twenty ticks with ten real packets send twenty not thirty`() = runTest {
        val tracker = MixCapableTracker()
        seedMix(tracker)
        val emitter = CoverTrafficEmitter(tracker, SphinxLayer(), ReticulumBridge())
        val kinds = mutableListOf<Boolean>()
        emitter.recordEmits = kinds
        repeat(10) { i ->
            emitter.offerReal(ByteArray(SphinxLayer.WIRE_LEN) { i.toByte() })
        }
        val sent = mutableListOf<ByteArray>()
        repeat(20) {
            emitter.emitOnce()?.let { sent += it }
        }
        assertEquals(20, sent.size)
        assertEquals(20, kinds.size)
        assertEquals(10, kinds.count { it })
        assertEquals(10, kinds.count { !it })
    }

    private suspend fun seedMix(tracker: MixCapableTracker, count: Int = 3) {
        val nacl = NaclBridge()
        val first = System.currentTimeMillis() - MixCapableTracker.MIN_UPTIME_MS - 1_000
        val now = System.currentTimeMillis()
        repeat(count) { i ->
            val priv = ByteArray(32) { (9 + i).toByte() }
            nacl.clampX25519(priv)
            val pub = nacl.x25519Base(priv)
            val mesh = ByteArray(16) { (7 + i).toByte() }
            val peer = MixCapablePeer(
                meshId = mesh,
                mixPublicKey = pub,
                isMixCapable = true,
                isInternetCapable = false,
                interfaceIsRf = true,
                isRfBearer = true,
                signatureValid = true,
                lastSeenMs = first,
                inboundBearer = BearerType.WIFI_LAN,
            )
            tracker.upsert(peer)
            tracker.upsert(peer.copy(lastSeenMs = now, meshId = mesh.copyOf(), mixPublicKey = pub.copyOf()))
        }
    }
}
