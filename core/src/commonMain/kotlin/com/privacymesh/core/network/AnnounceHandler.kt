package com.privacymesh.core.network

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.entities.PeerEntity
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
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
 * TODO: replace with the librns announce callback format once ReticulumBridge ships.
 */
@Singleton
class AnnounceHandler @Inject constructor(
    private val tracker: MixCapableTracker,
    private val peerDao: PeerDao,
) {
    suspend fun onAnnounce(raw: ByteArray, bearer: BearerType) = withContext(Dispatchers.Default) {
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
        SecureLog.d("AnnounceHandler") {
            "announce bearer=${bearer.name} mix=${parsed.isMixCapable} " +
                "internet=${parsed.isInternetCapable} jurisdiction=${parsed.jurisdiction}"
        }
    }

    private fun parse(raw: ByteArray, bearer: BearerType): MixCapablePeer? {
        // Minimum: 16 (meshId) + 32 (mixPk) + 1 (flags) = 49 bytes
        if (raw.size < 49) return null
        val meshId = raw.copyOfRange(0, 16)
        val mixPk = raw.copyOfRange(16, 48)
        val flags = raw[48].toInt() and 0xFF
        val isMix = flags and 0x01 != 0
        val isInternet = flags and 0x02 != 0

        var jurisdiction: String? = null
        var relayPublicKey: ByteArray? = null

        if (isInternet) {
            // Parse jurisdiction length + string + relay public key
            if (raw.size < 51) return null
            val jurisdictionLen = ((raw[49].toInt() and 0xFF) shl 8) or (raw[50].toInt() and 0xFF)
            if (jurisdictionLen < 0 || jurisdictionLen > 8) return null  // sanity check
            val jEnd = 51 + jurisdictionLen
            if (raw.size < jEnd + 32) return null
            jurisdiction = if (jurisdictionLen > 0) {
                String(raw.copyOfRange(51, jEnd), Charsets.US_ASCII)
                    .uppercase()
                    .filter { it.isLetter() }
                    .take(8)
                    .ifEmpty { null }
            } else null
            relayPublicKey = raw.copyOfRange(jEnd, jEnd + 32)
            // Reject if relay public key is all zeros (invalid)
            if (relayPublicKey.all { it == 0.toByte() }) relayPublicKey = null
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
        )
    }
}
