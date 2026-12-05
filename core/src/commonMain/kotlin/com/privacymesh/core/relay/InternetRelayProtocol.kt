package com.privacymesh.core.relay

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.crypto.HkdfSha256
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import java.security.SecureRandom
import kotlin.random.Random
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Profile 3: X25519 ephemeral + AES-256-GCM CONNECT-proxy to an
 * INTERNET_CAPABLE node. No Tor. No multi-hop after the relay. Retry every
 * 5 minutes; notify after 15 minutes if none found.
 */
@Singleton
class InternetRelayProtocol @Inject constructor(
    private val tracker: MixCapableTracker,
) {
    data class Session(
        val node: InternetCapableNode,
        val sessionKey: ByteArray,
        val streamId: ByteArray,
        /** Sender's ephemeral X25519 public key; must be sent to relay in the OPEN frame. */
        val ephPublic: ByteArray,
    )

    data class Frame(
        val nonce: ByteArray,
        val ciphertext: ByteArray,
    )

    sealed class Discovery {
        data object Searching : Discovery()
        data class Found(val node: InternetCapableNode) : Discovery()
        data class Waiting(val elapsedMs: Long) : Discovery()
        data object NotifyUser : Discovery()
    }

    private val _discovery = MutableStateFlow<Discovery>(Discovery.Searching)
    val discovery: StateFlow<Discovery> = _discovery.asStateFlow()

    suspend fun openSession(hostPort: String): AppResult<Session> {
        val node = pickNode() ?: return AppResult.Failure(
            "No INTERNET_CAPABLE node found. Retrying every 5 minutes.",
        )
        val eph = Curve25519.generatePrivate()
        try {
            val ephPub = Curve25519.publicFromPrivate(eph)
            val ss = Curve25519.sharedSecret(eph, node.relayPublicKey)
                ?: return AppResult.Failure("Relay public key rejected")
            val key = try {
                HkdfSha256.derive(ss, INFO, SESSION_KEY_LEN, salt = node.meshId)
            } finally {
                ss.fill(0)
            }
            val streamId = ByteArray(STREAM_ID_LEN).also { SecureRandom().nextBytes(it) }
            return AppResult.Success(Session(node, key, streamId, ephPub))
        } finally {
            eph.fill(0)
        }
    }

    fun encrypt(session: Session, destHostPort: ByteArray, plaintext: ByteArray): Frame {
        val nonce = ByteArray(NONCE_LEN).also { SecureRandom().nextBytes(it) }
        val cipher = gcm(session.sessionKey, nonce, Cipher.ENCRYPT_MODE)
        cipher.updateAAD(destHostPort + session.streamId + nonce)
        return Frame(nonce, cipher.doFinal(plaintext))
    }

    fun decrypt(session: Session, destHostPort: ByteArray, frame: Frame): AppResult<ByteArray> {
        return try {
            val cipher = gcm(session.sessionKey, frame.nonce, Cipher.DECRYPT_MODE)
            cipher.updateAAD(destHostPort + session.streamId + frame.nonce)
            AppResult.Success(cipher.doFinal(frame.ciphertext))
        } catch (_: Exception) {
            AppResult.Failure("Relay frame authentication failed")
        }
    }

    /**
     * Discovery loop. Caller owns the coroutine.
     */
    suspend fun awaitNode(timeoutNotifyMs: Long = NOTIFY_TIMEOUT_MS, retryMs: Long = RETRY_MS) {
        val started = System.currentTimeMillis()
        var notified = false
        while (true) {
            val node = pickNode()
            if (node != null) {
                _discovery.value = Discovery.Found(node)
                return
            }
            val elapsed = System.currentTimeMillis() - started
            if (!notified && elapsed >= timeoutNotifyMs) {
                notified = true
                _discovery.value = Discovery.NotifyUser
                SecureLog.w(TAG, "No INTERNET_CAPABLE node after 15 minutes")
            } else {
                _discovery.value = Discovery.Waiting(elapsed)
            }
            delay(retryMs + Random.nextLong(0L, retryMs.coerceAtLeast(1L)))
        }
    }

    private suspend fun pickNode(): InternetCapableNode? {
        val peers = tracker.internetCapable()
        val pool = peers.mapNotNull { peer ->
            val relayPk = peer.relayPublicKey ?: return@mapNotNull null
            if (relayPk.size != X25519_LEN) return@mapNotNull null
            InternetCapableNode(
                meshId = peer.meshId,
                jurisdiction = peer.jurisdiction?.takeIf { it.isNotBlank() } ?: UNKNOWN_JURISDICTION,
                bandwidthKbps = peer.bandwidthKbps,
                relayPort = RELAY_PORT,
                relayPublicKey = relayPk,
                lastSeenMs = peer.lastSeenMs,
                rfHops = 1,
            )
        }
        return Companion.pickNode(pool)
    }

    companion object {
        private const val TAG = "InternetRelay"
        private const val INFO = "exit-relay-v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val AES = "AES"
        private const val X25519_LEN = 32
        private const val SESSION_KEY_LEN = 32
        private const val STREAM_ID_LEN = 8
        private const val NONCE_LEN = 12
        private const val GCM_TAG_BITS = 128
        private const val RELAY_PORT = 7777
        private const val NOTIFY_TIMEOUT_MS = 15 * 60_000L
        private const val RETRY_MS = 5 * 60_000L
        /** Null/blank peer jurisdiction is untrusted, not the ISO "UN" code. */
        private const val UNKNOWN_JURISDICTION = "UNKNOWN"
        private const val PENALTY_HIGH_RESISTANCE = 10
        private const val PENALTY_UNKNOWN = 50
        private const val PENALTY_NEUTRAL = 30
        private const val PENALTY_FOURTEEN_EYES = 60
        private const val PENALTY_FIVE_EYES = 85
        private val AU_EXTERNAL_TERRITORIES = setOf("CX", "CC", "NF", "HM")

        private fun gcm(key: ByteArray, nonce: ByteArray, mode: Int): Cipher {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(mode, SecretKeySpec(key, AES), GCMParameterSpec(GCM_TAG_BITS, nonce))
            return cipher
        }

        /**
         * Hard-reject AU exits (spec §14b Profile 3). Lower penalty = preferred.
         * Uniform sample from the best quartile avoids PoA herding.
         * Exposed for tests; not a complete legal database — self-reported by relay.
         */
        internal fun pickNode(
            pool: List<InternetCapableNode>,
            profile: RoutingProfile = RoutingProfile.INTERNET_DOWN_RELAY,
        ): InternetCapableNode? {
            val candidates = pool
                .filter { it.relayPublicKey.size == X25519_LEN }
                .filterNot { isAu(it.jurisdiction) }
                .filter { allowedJurisdiction(profile, it.jurisdiction) }
            if (candidates.isEmpty()) return null
            val sorted = candidates.sortedBy { jurisdictionPenalty(it.jurisdiction) }
            val topQuartile = sorted.take((sorted.size / 4).coerceAtLeast(1))
            return topQuartile.random()
        }

        private fun allowedJurisdiction(profile: RoutingProfile, jurisdiction: String): Boolean {
            val unknown = jurisdiction.isBlank() ||
                jurisdiction.equals("UN", ignoreCase = true) ||
                jurisdiction.equals("UNKNOWN", ignoreCase = true)
            if (profile == RoutingProfile.MAX_PRIVACY && unknown) return false
            return true
        }

        private fun isAu(code: String?): Boolean {
            val c = code?.uppercase() ?: return false
            return c == "AU" || c.startsWith("AU-") || c == "AUS" || c in AU_EXTERNAL_TERRITORIES
        }

        /**
         * Lower score = more preferred relay jurisdiction.
         * AU is excluded before this is called (hard reject).
         */
        private fun jurisdictionPenalty(cc: String?): Int = when (cc?.uppercase()) {
            "AU" -> Int.MAX_VALUE
            "US", "CA", "GB", "NZ" -> PENALTY_FIVE_EYES
            "DE", "FR", "NL", "SE", "NO", "DK",
            "BE", "IT", "ES", "PT", "PL" -> PENALTY_FOURTEEN_EYES
            "CH", "IS" -> PENALTY_HIGH_RESISTANCE
            null, "UN", "UNKNOWN" -> PENALTY_UNKNOWN
            else -> PENALTY_NEUTRAL
        }
    }
}
