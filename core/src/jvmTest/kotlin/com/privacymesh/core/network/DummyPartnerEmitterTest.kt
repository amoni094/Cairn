package com.privacymesh.core.network

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.NaclBridge
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.entities.ConversationEntity
import com.privacymesh.core.db.entities.MessageEntity
import com.privacymesh.core.messaging.LxmfSealedEnvelope
import com.privacymesh.core.routing.AdvancedRoutingConfig
import com.privacymesh.core.routing.BearerDiversityScorer
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.routing.CompellabilityScorer
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class DummyPartnerEmitterTest {

    @Test
    fun testDummyIsValidLxmf() = runTest {
        val env = testEnv()
        env.emitter.scope = this
        env.emitter.delaySampler = { 0L }
        val realDest = ByteArray(16) { 0xEE.toByte() }
        env.emitter.onRealSent(realDest, 32)
        advanceUntilIdle()
        val dummy = env.emitter.pollReady()
        assertNotNull(dummy, env.emitter.lastBuildFail ?: "pollReady null")
        assertEquals(LxmfSealedEnvelope.VERSION_V2, dummy.lxmfWire[0])
        val decoded = env.envelope.decode(dummy.lxmfWire)
        assertTrue(decoded is AppResult.Success, "dummy must decode as LxmfSealedEnvelope")
        val opened = decoded as AppResult.Success
        assertTrue(opened.value.isV2)
        val destIdentity = Curve25519.generatePrivate()
        val destOpen = env.envelope.openV2(destIdentity, opened.value)
        assertTrue(destOpen is AppResult.Failure, "openV2 with dest identity must fail GCM")
        val throwaway = Curve25519.generatePrivate()
        val throwawayOpen = env.envelope.openV2(throwaway, opened.value)
        assertTrue(throwawayOpen is AppResult.Failure, "openV2 with throwaway (wiped) must fail")
    }

    @Test
    fun testDummyDestNotRealDest() = runTest {
        val env = testEnv()
        env.emitter.scope = this
        env.emitter.delaySampler = { 0L }
        val realDest = ByteArray(16) { 0xEE.toByte() }
        env.emitter.onRealSent(realDest, 32)
        advanceUntilIdle()
        val dummy = env.emitter.pollReady()
        assertNotNull(dummy, env.emitter.lastBuildFail ?: "pollReady null")
        assertFalse(dummy.destMeshId.contentEquals(realDest))
        assertEquals(SphinxLayer.WIRE_LEN, dummy.sphinxPacket.size)
    }

    @Test
    fun testCreditAccumulation() = runTest {
        val env = testEnv()
        env.emitter.scope = this
        env.emitter.delaySampler = { 60_000L }
        val dest = ByteArray(16) { 0xEE.toByte() }
        env.emitter.onRealSent(dest, 32)
        assertEquals(3, env.emitter.creditCount())
        env.emitter.onRealSent(dest, 32)
        assertEquals(6, env.emitter.creditCount())
        repeat(10) { env.emitter.onRealSent(dest, 32) }
        assertEquals(24, env.emitter.creditCount())
    }

    @Test
    fun testCreditExpiry() = runTest {
        val env = testEnv()
        env.emitter.scope = this
        var now = 1_000_000L
        env.emitter.nowMs = { now }
        env.emitter.delaySampler = { 1L }
        env.emitter.onRealSent(ByteArray(16) { 0xEE.toByte() }, 32)
        assertEquals(3, env.emitter.creditCount())
        now += DummyPartnerEmitter.CREDIT_TTL_MS + 1
        advanceUntilIdle()
        assertNull(env.emitter.pollReady())
        assertEquals(0, env.emitter.creditCount())
    }

    @Test
    fun testGateFalse() = runTest {
        val env = testEnv()
        env.emitter.scope = this
        env.emitter.delaySampler = { 0L }
        env.emitter.allowedOverride = false
        env.emitter.onRealSent(ByteArray(16) { 0xEE.toByte() }, 32)
        advanceUntilIdle()
        assertNull(env.emitter.pollReady())
        env.emitter.enqueueReady(
            DummyPayload(
                destMeshId = ByteArray(16) { 1 },
                sphinxPacket = ByteArray(SphinxLayer.WIRE_LEN),
                profile = RoutingProfile.MAX_PRIVACY,
                lxmfWire = byteArrayOf(LxmfSealedEnvelope.VERSION_V2),
            ),
        )
        assertNull(env.emitter.pollReady())
    }

    @Test
    fun testCoverSlotPriority() = runTest {
        val tracker = MixCapableTracker()
        seedMix(tracker, count = 3)
        val dummy = DummyPartnerEmitter(
            tracker = tracker,
            keys = testKeys(),
            gate = DummyPartnerGate(),
            pathSelector = testPathSelector(),
            sphinx = SphinxLayer(),
            envelope = LxmfSealedEnvelope(),
        )
        dummy.allowedOverride = true
        val lxmf = byteArrayOf(LxmfSealedEnvelope.VERSION_V2, 0x01, 0x02)
        dummy.enqueueReady(
            DummyPayload(
                destMeshId = ByteArray(16) { 9 },
                sphinxPacket = ByteArray(SphinxLayer.WIRE_LEN) { 7 },
                profile = RoutingProfile.MAX_PRIVACY,
                lxmfWire = lxmf,
            ),
        )
        val emitter = CoverTrafficEmitter(tracker, SphinxLayer(), ReticulumBridge(), dummyPartner = dummy)
        emitter.offerReal(ByteArray(SphinxLayer.WIRE_LEN) { 3 })
        val withBoth = emitter.emitOnce()
        assertNotNull(withBoth)
        assertEquals(CoverTrafficEmitter.EmitKind.REAL, emitter.lastKind)

        val withDummy = emitter.emitOnce()
        assertNotNull(withDummy)
        assertEquals(CoverTrafficEmitter.EmitKind.DUMMY_LXMF, emitter.lastKind)
        val inner = emitter.lastEmittedInner
        assertNotNull(inner)
        assertEquals(LxmfSealedEnvelope.VERSION_V2, inner[0])
        assertFalse(InboundPacketHandler.isCover(inner))

        val cover = emitter.emitOnce()
        assertNotNull(cover)
        assertEquals(CoverTrafficEmitter.EmitKind.COVER, emitter.lastKind)
        val coverInner = emitter.lastEmittedInner
        assertNotNull(coverInner)
        assertEquals(InboundPacketHandler.COVER_MAGIC_0, coverInner[0])
        assertEquals(InboundPacketHandler.COVER_MAGIC_1, coverInner[1])
        assertTrue(InboundPacketHandler.isCover(coverInner))
    }

    @Test
    fun testNoConversationRow() = runTest {
        val conversations = MemConversationDao()
        val messages = MemMessageDao()
        val env = testEnv()
        env.emitter.scope = this
        env.emitter.delaySampler = { 0L }
        env.emitter.onRealSent(ByteArray(16) { 0xEE.toByte() }, 64)
        advanceUntilIdle()
        assertNotNull(env.emitter.pollReady(), env.emitter.lastBuildFail ?: "pollReady null")
        assertTrue(conversations.rows.isEmpty())
        assertTrue(messages.rows.isEmpty())
    }

    @Test
    fun testInternetDownRelayProfileSkipped() = runTest {
        val env = testEnv()
        env.emitter.scope = this
        env.emitter.delaySampler = { 0L }
        env.emitter.profileProvider = { RoutingProfile.INTERNET_DOWN_RELAY }
        env.emitter.onRealSent(ByteArray(16) { 0xEE.toByte() }, 32)
        advanceUntilIdle()
        assertEquals(0, env.emitter.creditCount())
        assertNull(env.emitter.pollReady())
    }

    private data class Env(
        val emitter: DummyPartnerEmitter,
        val envelope: LxmfSealedEnvelope,
    )

    private suspend fun testEnv(): Env {
        val tracker = MixCapableTracker()
        seedMix(tracker, count = 20)
        val envelope = LxmfSealedEnvelope()
        val emitter = DummyPartnerEmitter(
            tracker = tracker,
            keys = testKeys(),
            gate = DummyPartnerGate(),
            pathSelector = testPathSelector(),
            sphinx = SphinxLayer(),
            envelope = envelope,
        )
        emitter.profileProvider = { RoutingProfile.MAX_PRIVACY }
        emitter.selfMeshIdOverride = ByteArray(16) { 0x11 }
        return Env(emitter, envelope)
    }

    private fun testKeys(): KeyManager {
        val tmp = java.io.File(System.getProperty("java.io.tmpdir"), "pm-dummy-${System.nanoTime()}")
        tmp.mkdirs()
        return KeyManager(NaclBridge(), tmp.absolutePath)
    }

    private fun testPathSelector(): PathSelector {
        val config = AdvancedRoutingConfig.DEFAULT
        return PathSelector(
            CompellabilityScorer(),
            BearerDiversityScorer(),
            FakeMeshPreferences(config),
            config,
        )
    }

    private suspend fun seedMix(tracker: MixCapableTracker, count: Int) {
        val nacl = NaclBridge()
        val first = System.currentTimeMillis() - MixCapableTracker.MIN_UPTIME_MS - 1_000
        val now = System.currentTimeMillis()
        repeat(count) { i ->
            val priv = ByteArray(32) { (9 + i).toByte() }
            nacl.clampX25519(priv)
            val pub = nacl.x25519Base(priv)
            val mesh = ByteArray(16) { idx -> if (idx == 0) (0x70 + i).toByte() else i.toByte() }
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
                jurisdiction = "CH",
                rfNeighbourhood = "n$i",
                inviteLineage = "l$i",
            )
            tracker.upsert(peer)
            tracker.upsert(peer.copy(lastSeenMs = now, meshId = mesh.copyOf(), mixPublicKey = pub.copyOf()))
        }
    }

    private class FakeMeshPreferences(
        var routing: AdvancedRoutingConfig,
    ) : MeshPreferences {
        private val profileState = MutableStateFlow(RoutingProfile.MAX_PRIVACY)
        private val flags = MutableStateFlow(false)
        override val profileFlow: Flow<RoutingProfile> = profileState
        override val meshRelay: Flow<Boolean> = flags
        override val torRelay: Flow<Boolean> = flags
        override val torBridge: Flow<Boolean> = flags
        override val mailbox: Flow<Boolean> = flags
        override val internetRelay: Flow<Boolean> = flags
        override var cachedProfile: RoutingProfile = RoutingProfile.MAX_PRIVACY
        override suspend fun profile(): RoutingProfile = RoutingProfile.MAX_PRIVACY
        override suspend fun setProfile(profile: RoutingProfile) {
            cachedProfile = profile
        }
        override suspend fun setFlag(keyName: String, value: Boolean) = Unit
        override suspend fun advancedRoutingConfig(): AdvancedRoutingConfig = routing
        override suspend fun setAdvancedRoutingConfig(config: AdvancedRoutingConfig) {
            routing = config
        }
    }

    private class MemConversationDao : ConversationDao {
        val rows = mutableListOf<ConversationEntity>()
        override fun observeAll(): Flow<List<ConversationEntity>> = emptyFlow()
        override suspend fun get(id: Long): ConversationEntity? = rows.find { it.id == id }
        override suspend fun byPeer(peerMeshId: ByteArray): ConversationEntity? =
            rows.find { it.peerMeshId.contentEquals(peerMeshId) }
        override suspend fun byIdentityX25519(identityX25519: ByteArray): ConversationEntity? =
            rows.find { it.identityX25519?.contentEquals(identityX25519) == true }
        override suspend fun upsert(entity: ConversationEntity): Long {
            rows += entity
            return entity.id
        }
        override suspend fun update(entity: ConversationEntity) {}
    }

    private class MemMessageDao : MessageDao {
        val rows = mutableListOf<MessageEntity>()
        override fun observeByConversation(conversationId: Long): Flow<List<MessageEntity>> = emptyFlow()
        override suspend fun latest(conversationId: Long): MessageEntity? = null
        override suspend fun insert(message: MessageEntity): Long {
            rows += message
            return message.id
        }
        override suspend fun updateStatus(id: Long, status: String) {}
        override suspend fun countQueued(): Int = 0
        override suspend fun deleteOldestQueued() {}
        override suspend fun deleteOlderThan(cutoff: Long) {}
        override suspend fun listQueued(): List<MessageEntity> = emptyList()
    }
}
