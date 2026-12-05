package com.privacymesh.core.network

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.crypto.IdentityDerivation
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.NaclBridge
import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.entities.ConversationEntity
import com.privacymesh.core.db.entities.PeerEntity
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.constantTimeEquals
import com.privacymesh.core.util.wipe
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Parses RNS announces into [MixCapablePeer] records.
 *
 * Wire layout (signed announce):
 *   [0..15]  meshId (16 bytes)
 *   [16..47] mixPublicKey (32 bytes, rotating X25519 mix epoch public key)
 *   [48]     flags: bit 0 = MIX_CAPABLE, bit 1 = INTERNET_CAPABLE
 *   [49..52] epochDay (uint32 big-endian, days since Unix epoch)
 *   [53..84] signPublicKey (32 bytes Ed25519 identity public key)
 *   [85..86] jurisdictionLen (uint16 big-endian)
 *   [87..)   jurisdiction ASCII (max 8), then relayPublicKey (32) iff INTERNET_CAPABLE
 *   last 64  Ed25519 signature over SHA-256(meshId || mixPublicKey || flags || epochDay || signPublicKey || jurisdiction)
 *
 * Phase 1 does not carry rfNeighbourhood / inviteLineage; those stay null.
 */
@Singleton
class AnnounceHandler @Inject constructor(
    private val tracker: MixCapableTracker,
    private val peerDao: PeerDao,
    private val conversationDao: ConversationDao,
    private val nacl: NaclBridge,
) {
    private val lastSeen = ConcurrentHashMap<String, Long>()
    private val counts = ConcurrentHashMap<String, Int>()

    @Volatile
    private var loggedStubVerify = false

    suspend fun onAnnounce(raw: ByteArray, bearer: BearerType) = withContext(Dispatchers.Default) {
        val key = raw.take(16).joinToString("") { "%02x".format(it) }
        val now = System.currentTimeMillis()
        if (lastSeen.size > 1024) {
            val cutoff = now - 2 * WINDOW_MS
            lastSeen.entries.removeIf { it.value < cutoff }
            counts.keys.retainAll(lastSeen.keys)
        }
        if (lastSeen.size >= MAX_RATE_KEYS && !lastSeen.containsKey(key)) {
            val oldest = lastSeen.entries.minByOrNull { it.value }?.key
            if (oldest != null) {
                lastSeen.remove(oldest)
                counts.remove(oldest)
            }
        }
        val last = lastSeen[key] ?: 0L
        val count = if (now - last > WINDOW_MS) {
            lastSeen[key] = now
            1
        } else {
            counts[key]?.plus(1) ?: 1
        }
        counts[key] = count
        if (count > 10) return@withContext
        val parsed = parse(raw, bearer) ?: return@withContext
        tracker.upsert(parsed)
        peerDao.upsert(
            PeerEntity(
                meshId = parsed.meshId,
                displayName = "peer",
                isMixCapable = parsed.isMixCapable,
                isInternetCapable = parsed.isInternetCapable,
                compellabilityScore = bearer.compellability,
                lastSeen = parsed.lastSeenMs,
            ),
        )
        val signPk = parsed.signPublicKey
        val pin = signPk?.let { nacl.ed25519PkToX25519(it) }
        if (pin != null) {
            val existing = conversationDao.byPeer(parsed.meshId)
            if (existing == null) {
                val now = System.currentTimeMillis()
                conversationDao.upsert(
                    ConversationEntity(
                        peerMeshId = parsed.meshId,
                        displayName = parsed.meshId.take(8).joinToString("") { "%02x".format(it) },
                        lastMessageTime = now,
                        peerX25519PublicKey = pin,
                    ),
                )
            } else {
                val existingKey = existing.peerX25519PublicKey
                if (existingKey == null) {
                    conversationDao.update(existing.copy(peerX25519PublicKey = pin))
                } else if (!existingKey.contentEquals(pin)) {
                    val meshHex = parsed.meshId.joinToString("") { "%02x".format(it) }
                    SecureLog.w(TAG, "meshId key mismatch: ignoring announce pubkey change for $meshHex")
                }
            }
        }
        SecureLog.d(TAG) {
            "announce bearer=${bearer.name} mix=${parsed.isMixCapable} " +
                "internet=${parsed.isInternetCapable} jurisdiction=${parsed.jurisdiction} " +
                "sig=${parsed.signatureValid}"
        }
    }

    /**
     * Build a signed announce using the local identity and current mix epoch key.
     */
    suspend fun buildSigned(
        keys: KeyManager,
        isMixCapable: Boolean,
        isInternetCapable: Boolean,
        jurisdiction: String? = null,
        relayPublicKey: ByteArray? = null,
    ): ByteArray? {
        val meshId = keys.meshId().getOrNull() ?: return null
        val signPk = keys.identityPublicKey().getOrNull() ?: return null
        val mixPk = keys.mixX25519Public()
        return try {
            val flags = ((if (isMixCapable) 0x01 else 0) or (if (isInternetCapable) 0x02 else 0)).toByte()
            val epoch = epochDay()
            val jurBytes = (jurisdiction ?: "").toByteArray(Charsets.US_ASCII)
            val preimage = signedPreimage(meshId, mixPk, flags, epoch, jurBytes, signPk)
            val sig = when (val r = keys.ed25519Sign(preimage)) {
                is AppResult.Success -> r.value
                is AppResult.Failure -> return null
            }
            encode(
                meshId = meshId,
                mixPublicKey = mixPk,
                flags = flags,
                epochDay = epoch,
                signPublicKey = signPk,
                jurisdiction = jurBytes,
                relayPublicKey = if (isInternetCapable) relayPublicKey else null,
                signature = sig,
            )
        } finally {
            meshId.wipe()
            signPk.wipe()
        }
    }

    private fun parse(raw: ByteArray, bearer: BearerType): MixCapablePeer? {
        if (raw.size < MIN_SIGNED_LEN) return null
        val signature = raw.copyOfRange(raw.size - SIG_LEN, raw.size)
        val body = raw.size - SIG_LEN
        if (body < JURISDICTION_DATA_OFFSET) return null

        val meshId = raw.copyOfRange(0, MESH_ID_LEN)
        val mixPk = raw.copyOfRange(MESH_ID_LEN, FLAGS_OFFSET)
        val flags = raw[FLAGS_OFFSET]
        val flagsInt = flags.toInt() and 0xFF
        val isMix = flagsInt and 0x01 != 0
        val isInternet = flagsInt and 0x02 != 0
        val epoch = readU32(raw, EPOCH_OFFSET)
        val signPk = raw.copyOfRange(SIGN_PK_OFFSET, SIGN_PK_OFFSET + SIGN_PK_LEN)
        if (meshId.all { it == 0.toByte() }) return null
        if (signPk.all { it == 0.toByte() }) return null
        if (Curve25519.isLowOrder(mixPk)) return null

        val jurisdictionLen =
            ((raw[JURISDICTION_LEN_OFFSET].toInt() and 0xFF) shl 8) or
                (raw[JURISDICTION_LEN_OFFSET + 1].toInt() and 0xFF)
        if (jurisdictionLen > MAX_JURISDICTION_LEN) return null
        val jEnd = JURISDICTION_DATA_OFFSET + jurisdictionLen
        if (body < jEnd) return null
        val jurBytes = if (jurisdictionLen > 0) raw.copyOfRange(JURISDICTION_DATA_OFFSET, jEnd) else ByteArray(0)
        val jurisdiction = if (jurBytes.isNotEmpty()) {
            String(jurBytes, Charsets.US_ASCII).uppercase().filter { it.isLetter() }
                .take(MAX_JURISDICTION_LEN).ifEmpty { null }
        } else {
            null
        }

        var relayPublicKey: ByteArray? = null
        if (isInternet) {
            if (body < jEnd + RELAY_PK_LEN) return null
            relayPublicKey = raw.copyOfRange(jEnd, jEnd + RELAY_PK_LEN)
            if (relayPublicKey.all { it == 0.toByte() }) relayPublicKey = null
            if (relayPublicKey != null && Curve25519.isLowOrder(relayPublicKey)) return null
        }

        val today = epochDay()
        if (kotlin.math.abs(epoch - today) > 1) return null

        val preimage = signedPreimage(meshId, mixPk, flags, epoch, jurBytes, signPk)
        val signatureValid = verifyAnnounce(preimage, signature, signPk) ?: return null
        val expectedMeshId = IdentityDerivation.meshId(signPk)
        if (!meshId.constantTimeEquals(expectedMeshId)) return null

        return MixCapablePeer(
            meshId = meshId,
            mixPublicKey = mixPk,
            isMixCapable = isMix,
            isInternetCapable = isInternet,
            jurisdiction = jurisdiction,
            relayPublicKey = relayPublicKey,
            interfaceIsRf = bearer.isRf,
            isRfBearer = bearer.isRf,
            lastSeenMs = System.currentTimeMillis(),
            inboundBearer = bearer,
            signatureValid = signatureValid,
            signPublicKey = signPk,
        )
    }

    /**
     * @return true when verification ran and succeeded; null to drop the announce.
     * Fail-closed when libsodium is unavailable — never stub-accept.
     */
    private fun verifyAnnounce(preimage: ByteArray, signature: ByteArray, signPk: ByteArray): Boolean? {
        if (!nacl.canVerifyAnnounces) {
            if (!loggedStubVerify) {
                loggedStubVerify = true
                SecureLog.w(TAG, "libsodium unavailable; dropping announce signatures (fail-closed)")
            }
            return null
        }
        return if (nacl.ed25519Verify(preimage, signature, signPk)) true else null
    }

    companion object {
        const val TAG = "AnnounceHandler"
        const val WINDOW_MS = 60_000L
        const val MAX_RATE_KEYS = 4096
        const val MESH_ID_LEN = 16
        const val MIX_PK_LEN = 32
        const val FLAGS_OFFSET = MESH_ID_LEN + MIX_PK_LEN // 48
        const val EPOCH_OFFSET = FLAGS_OFFSET + 1 // 49
        const val EPOCH_LEN = 4
        const val SIGN_PK_OFFSET = EPOCH_OFFSET + EPOCH_LEN // 53
        const val SIGN_PK_LEN = 32
        const val JURISDICTION_LEN_OFFSET = SIGN_PK_OFFSET + SIGN_PK_LEN // 85
        const val JURISDICTION_LEN_BYTES = 2
        const val JURISDICTION_DATA_OFFSET = JURISDICTION_LEN_OFFSET + JURISDICTION_LEN_BYTES // 87
        const val MAX_JURISDICTION_LEN = 8
        const val RELAY_PK_LEN = 32
        const val SIG_LEN = 64
        const val MIN_SIGNED_LEN = JURISDICTION_DATA_OFFSET + SIG_LEN // 151

        fun epochDay(): Int = (System.currentTimeMillis() / 86_400_000L).toInt()

        fun signedPreimage(
            meshId: ByteArray,
            mixPublicKey: ByteArray,
            flags: Byte,
            epochDay: Int,
            jurisdiction: ByteArray,
            signPublicKey: ByteArray,
        ): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(meshId)
            md.update(mixPublicKey)
            md.update(flags)
            md.update(u32(epochDay))
            md.update(signPublicKey)
            md.update(jurisdiction)
            return md.digest()
        }

        fun encode(
            meshId: ByteArray,
            mixPublicKey: ByteArray,
            flags: Byte,
            epochDay: Int,
            signPublicKey: ByteArray,
            jurisdiction: ByteArray,
            relayPublicKey: ByteArray?,
            signature: ByteArray,
        ): ByteArray {
            require(meshId.size == MESH_ID_LEN)
            require(mixPublicKey.size == MIX_PK_LEN)
            require(signPublicKey.size == SIGN_PK_LEN)
            require(signature.size == SIG_LEN)
            val jur = jurisdiction.copyOf(jurisdiction.size.coerceAtMost(MAX_JURISDICTION_LEN))
            val internet = (flags.toInt() and 0x02) != 0
            val relay = if (internet) (relayPublicKey ?: ByteArray(RELAY_PK_LEN)) else null
            val size = JURISDICTION_DATA_OFFSET + jur.size + (relay?.size ?: 0) + SIG_LEN
            val out = ByteArray(size)
            meshId.copyInto(out, 0)
            mixPublicKey.copyInto(out, MESH_ID_LEN)
            out[FLAGS_OFFSET] = flags
            u32(epochDay).copyInto(out, EPOCH_OFFSET)
            signPublicKey.copyInto(out, SIGN_PK_OFFSET)
            out[JURISDICTION_LEN_OFFSET] = ((jur.size ushr 8) and 0xFF).toByte()
            out[JURISDICTION_LEN_OFFSET + 1] = (jur.size and 0xFF).toByte()
            jur.copyInto(out, JURISDICTION_DATA_OFFSET)
            var cursor = JURISDICTION_DATA_OFFSET + jur.size
            if (relay != null) {
                relay.copyInto(out, cursor)
                cursor += RELAY_PK_LEN
            }
            signature.copyInto(out, cursor)
            return out
        }

        private fun u32(value: Int): ByteArray = byteArrayOf(
            ((value ushr 24) and 0xFF).toByte(),
            ((value ushr 16) and 0xFF).toByte(),
            ((value ushr 8) and 0xFF).toByte(),
            (value and 0xFF).toByte(),
        )

        private fun readU32(raw: ByteArray, offset: Int): Int =
            ((raw[offset].toInt() and 0xFF) shl 24) or
                ((raw[offset + 1].toInt() and 0xFF) shl 16) or
                ((raw[offset + 2].toInt() and 0xFF) shl 8) or
                (raw[offset + 3].toInt() and 0xFF)
    }
}
