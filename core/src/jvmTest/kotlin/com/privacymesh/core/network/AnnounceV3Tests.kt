package com.privacymesh.core.network

import com.privacymesh.core.crypto.IdentityDerivation
import com.privacymesh.core.crypto.NaclBridge
import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.entities.ConversationEntity
import com.privacymesh.core.db.entities.PeerEntity
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow

private class MemPeerDao : PeerDao {
    override fun observeAll(): Flow<List<PeerEntity>> = MutableStateFlow(emptyList())
    override suspend fun mixCapable(): List<PeerEntity> = emptyList()
    override suspend fun internetCapable(): List<PeerEntity> = emptyList()
    override suspend fun upsert(peer: PeerEntity): Long = 0
    override suspend fun expireOlderThan(cutoff: Long) {}
}

private class MemConversationDao : ConversationDao {
    override fun observeAll(): Flow<List<ConversationEntity>> = MutableStateFlow(emptyList())
    override suspend fun get(id: Long): ConversationEntity? = null
    override suspend fun byPeer(peerMeshId: ByteArray): ConversationEntity? = null
    override suspend fun byIdentityX25519(identityX25519: ByteArray): ConversationEntity? = null
    override suspend fun upsert(entity: ConversationEntity): Long = 0
    override suspend fun update(entity: ConversationEntity) {}
}

internal fun v3Handler(): AnnounceHandler =
    AnnounceHandler(MixCapableTracker(), MemPeerDao(), MemConversationDao(), NaclBridge())

class AnnounceV3BuildParseTest {
    @Test
    fun buildThenParseRoundTrip() {
        val seed = ByteArray(32) { 7 }
        val mixPk = ByteArray(32) { 3 }
        val day = AnnounceHandler.epochDay()
        val handler = v3Handler()
        val frame = handler.buildV3(seed, mixPk, day)
        assertEquals(133, frame.size)
        assertEquals(0x03.toByte(), frame[0])
        val parsed = handler.parseV3(frame, today = day)
        assertNotNull(parsed)
        assertContentEquals(IdentityDerivation.epochPublicKey(seed, day), parsed.epochPk)
        assertContentEquals(mixPk, parsed.mixPk)
        assertEquals(day, parsed.epochDay)
        assertContentEquals(IdentityDerivation.epochMeshId(parsed.epochPk), parsed.epochMeshId)
        assertNull(parsed.tofuPin)
    }
}

class AnnounceV3TofuTest {
    @Test
    fun expectedEpochPkMatchesBuildV3() {
        val seed = ByteArray(32) { 9 }
        val day = AnnounceHandler.epochDay()
        val signPk = IdentityDerivation.identityPublicKeyFromSeed(seed)
        val frame = v3Handler().buildV3(seed, ByteArray(32) { 1 }, day)
        val epochPk = frame.copyOfRange(1, 33)
        assertContentEquals(IdentityDerivation.expectedEpochPk(signPk, day), epochPk)
    }
}

class AnnounceV3UnlinkableTest {
    @Test
    fun epochKeysDifferAcrossDaysAndFromSignPk() {
        val seed = ByteArray(32) { 11 }
        val d = 20_000
        val signPk = IdentityDerivation.identityPublicKeyFromSeed(seed)
        val a = IdentityDerivation.epochPublicKey(seed, d)
        val b = IdentityDerivation.epochPublicKey(seed, d + 1)
        assertEquals(false, a.contentEquals(b))
        assertEquals(false, a.contentEquals(signPk))
        assertEquals(false, b.contentEquals(signPk))
    }
}

class AnnounceV3LowOrderRejectTest {
    @Test
    fun identityPointEpochPkRejected() {
        val seed = ByteArray(32) { 13 }
        val day = AnnounceHandler.epochDay()
        val handler = v3Handler()
        val frame = handler.buildV3(seed, ByteArray(32) { 2 }, day)
        val identity = com.privacymesh.core.crypto.Ed25519.identityPoint()
        identity.copyInto(frame, 1)
        assertNull(handler.parseV3(frame, today = day))
    }
}

class AnnounceV3WindowTest {
    @Test
    fun epochDayOutsideWindowRejected() {
        val seed = ByteArray(32) { 15 }
        val day = AnnounceHandler.epochDay()
        val handler = v3Handler()
        val frame = handler.buildV3(seed, ByteArray(32) { 4 }, day)
        val far = day + 5
        frame[65] = ((far ushr 24) and 0xFF).toByte()
        frame[66] = ((far ushr 16) and 0xFF).toByte()
        frame[67] = ((far ushr 8) and 0xFF).toByte()
        frame[68] = (far and 0xFF).toByte()
        assertNull(handler.parseV3(frame, today = day))
    }
}
