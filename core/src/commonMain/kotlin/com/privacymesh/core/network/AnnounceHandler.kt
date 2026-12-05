package com.privacymesh.core.network

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.entities.PeerEntity
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Parses RNS announces into [MixCapablePeer] records.
 *
 * Wire layout (Phase 1 announce payload):
 *   [0..15]  meshId (16 bytes, truncated RNS destination hash)
 *   [16..47] mixPublicKey (32 bytes, X25519 mix epoch public key)
 *   [48]     flags byte:
 *              bit 0 = MIX_CAPABLE
 *              bit 1 = INTERNET_CAPABLE (EXIT_CAPABLE)
 *   [49..50] jurisdictionLen (uint16 big-endian), 0 if not internet-capable
 *   [51..51+jurisdictionLen-1] jurisdiction ISO country code (ASCII, max 8 chars)
 *   [51+jurisdictionLen..51+jurisdictionLen+31] relayPublicKey (32 bytes X25519, present iff INTERNET_CAPABLE)
 *
 * Phase 1 does not carry rfNeighbourhood / inviteLineage; those stay null
 * until a later announce version. PathSelector treats null as unknown
 * (no fake uniqueness via meshId).
 */
// Wire layout is the Phase 1 announce format (see field constants below).
// ReticulumBridge.onAnnounceReceived dispatches raw bytes here via MeshDaemon.wireInbound().
// When librns ships a richer announce structure, update parse() and the field constants.
@Singleton
class AnnounceHandler @Inject constructor(
    private val tracker: MixCapableTracker,
    private val peerDao: PeerDao,
    private val conversationDao: ConversationDao,
) {
    private val lastSeen = ConcurrentHashMap<String, Long>()
    private val counts = ConcurrentHashMap<String, Int>()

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
        conversationDao.byPeer(parsed.meshId)?.let { existing ->
            val existingKey = existing.peerX25519PublicKey
            if (existingKey == null) {
                conversationDao.update(existing.copy(peerX25519PublicKey = parsed.mixPublicKey.copyOf()))
            } else if (!existingKey.contentEquals(parsed.mixPublicKey)) {
                val meshHex = parsed.meshId.joinToString("") { "%02x".format(it) }
                SecureLog.w(TAG, "meshId key mismatch: ignoring announce pubkey change for $meshHex")
                // Do NOT update -- possible MITM or legitimate rotation not yet supported
            }
        }
        SecureLog.d(TAG) {
            "announce bearer=${bearer.name} mix=${parsed.isMixCapable} " +
                "internet=${parsed.isInternetCapable} jurisdiction=${parsed.jurisdiction}"
        }
    }

    private fun parse(raw: ByteArray, bearer: BearerType): MixCapablePeer? {
        if (raw.size < MIN_ANNOUNCE_LEN) return null
        val meshId = raw.copyOfRange(0, MESH_ID_LEN)
        val mixPk = raw.copyOfRange(MESH_ID_LEN, FLAGS_OFFSET)
        val flags = raw[FLAGS_OFFSET].toInt() and 0xFF
        val isMix = flags and 0x01 != 0
        val isInternet = flags and 0x02 != 0
        if (meshId.all { it == 0.toByte() }) return null
        if (Curve25519.isLowOrder(mixPk)) return null

        var jurisdiction: String? = null
        var relayPublicKey: ByteArray? = null

        if (isInternet) {
            if (raw.size < JURISDICTION_DATA_OFFSET) return null
            val jurisdictionLen =
                ((raw[JURISDICTION_LEN_OFFSET].toInt() and 0xFF) shl 8) or
                    (raw[JURISDICTION_LEN_OFFSET + 1].toInt() and 0xFF)
            if (jurisdictionLen > MAX_JURISDICTION_LEN) return null
            val jEnd = JURISDICTION_DATA_OFFSET + jurisdictionLen
            if (raw.size < jEnd + RELAY_PK_LEN) return null
            jurisdiction = if (jurisdictionLen > 0) {
                String(raw.copyOfRange(JURISDICTION_DATA_OFFSET, jEnd), Charsets.US_ASCII)
                    .uppercase()
                    .filter { it.isLetter() }
                    .take(MAX_JURISDICTION_LEN)
                    .ifEmpty { null }
            } else null
            relayPublicKey = raw.copyOfRange(jEnd, jEnd + RELAY_PK_LEN)
            if (relayPublicKey.all { it == 0.toByte() }) relayPublicKey = null
            if (relayPublicKey != null && Curve25519.isLowOrder(relayPublicKey)) return null
        }

        return MixCapablePeer(
            meshId = meshId,
            mixPublicKey = mixPk,
            isMixCapable = isMix,
            isInternetCapable = isInternet,
            jurisdiction = jurisdiction,
            relayPublicKey = relayPublicKey,
            interfaceIsRf = bearer.isRf,
            lastSeenMs = System.currentTimeMillis(),
            inboundBearer = bearer,
        )
    }

    private companion object {
        const val TAG = "AnnounceHandler"
        const val WINDOW_MS = 60_000L
        const val MAX_RATE_KEYS = 4096
        const val MESH_ID_LEN = 16
        const val MIX_PK_LEN = 32
        const val FLAGS_OFFSET = MESH_ID_LEN + MIX_PK_LEN  // 48
        const val MIN_ANNOUNCE_LEN = FLAGS_OFFSET + 1       // 49
        const val JURISDICTION_LEN_OFFSET = MIN_ANNOUNCE_LEN  // 49
        const val JURISDICTION_LEN_BYTES = 2
        const val JURISDICTION_DATA_OFFSET = JURISDICTION_LEN_OFFSET + JURISDICTION_LEN_BYTES  // 51
        const val MAX_JURISDICTION_LEN = 8
        const val RELAY_PK_LEN = 32
    }
}
