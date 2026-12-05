package com.privacymesh.core.network

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.NaclBridge
import com.privacymesh.core.crypto.ReplayCache
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.db.entities.ReplayTagEntity
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.routing.LoopProbeTracker
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

class CoverTrafficTest {

    @Test
    fun `dummy packet is 448 bytes`() = runTest {
        val tracker = MixCapableTracker()
        seedMix(tracker)
        val emitter = CoverTrafficEmitter(tracker, SphinxLayer(), ReticulumBridge())
        val wire = emitter.emitOnce()
        assertNotNull(wire)
        assertEquals(SphinxLayer.WIRE_LEN, wire.size)
        assertEquals(448, wire.size)
    }

    @Test
    fun `fewer than 3 distinct mixes skips the tick`() = runTest {
        val tracker = MixCapableTracker()
        seedMix(tracker, count = 2)
        val emitter = CoverTrafficEmitter(tracker, SphinxLayer(), ReticulumBridge())
        assertNull(emitter.emitOnce())
    }

    @Test
    fun `emitter fires within 2x the mean interval`() = runTest {
        val tracker = MixCapableTracker()
        seedMix(tracker)
        val emitter = CoverTrafficEmitter(tracker, SphinxLayer(), ReticulumBridge())
        val mean = CoverTrafficEmitter.MEAN_DELAY_MS.toLong()
        emitter.delaySampler = { mean }
        val job = launch { emitter.runForever() }
        try {
            advanceTimeBy(mean * 2)
            runCurrent()
            val wire = emitter.lastEmitted
            assertNotNull(wire, "cover emitter should fire within 2x mean")
            assertEquals(SphinxLayer.WIRE_LEN, wire.size)
        } finally {
            job.cancel()
        }
    }

    @Test
    fun `cover magic is dropped by deliverInner`() = runTest {
        val ingested = mutableListOf<ByteArray>()
        val tmp = java.io.File(System.getProperty("java.io.tmpdir"), "pm-cover-${System.nanoTime()}")
        tmp.mkdirs()
        val nacl = NaclBridge()
        val handler = InboundPacketHandler(
            sphinx = SphinxLayer(nacl),
            replay = ReplayCache(EmptyReplayTagDao()),
            keys = KeyManager(nacl, tmp.absolutePath),
            reticulum = ReticulumBridge(),
            nacl = nacl,
            loopProbes = LoopProbeTracker(),
            initialEngine = MeshLocalDelivery { ingested.add(it.copyOf()) },
        )
        val cover = ByteArray(SphinxLayer.PAYLOAD_LEN)
        cover[0] = InboundPacketHandler.COVER_MAGIC_0
        cover[1] = InboundPacketHandler.COVER_MAGIC_1
        handler.deliverInner(cover)
        assertTrue(ingested.isEmpty())
        assertTrue(InboundPacketHandler.isCover(cover))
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

    private class EmptyReplayTagDao : ReplayTagDao {
        override suspend fun tagsForEpoch(epoch: Long): List<ByteArray> = emptyList()
        override suspend fun allHashes(): List<ByteArray> = emptyList()
        override suspend fun allTags(): List<ByteArray> = emptyList()
        override suspend fun count(tagHash: ByteArray): Int = 0
        override suspend fun insert(tag: ReplayTagEntity): Long = 0L
        override suspend fun deleteOlderThan(epoch: Long) {}
        override suspend fun pruneOlderThan(epoch: Long): Int = 0
        override suspend fun wipeAll() {}
        override suspend fun deleteOldest(limit: Int): Int = 0
    }
}
