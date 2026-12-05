package com.privacymesh.core.relay

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.crypto.HkdfSha256
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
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
                HkdfSha256.derive(ss, INFO, 32, salt = node.meshId)
            } finally {
                ss.fill(0)
            }
            val streamId = ByteArray(8).also { SecureRandom().nextBytes(it) }
            return AppResult.Success(Session(node, key, streamId, ephPub))
        } finally {
            eph.fill(0)
        }
    }

    fun encrypt(session: Session, destHostPort: ByteArray, plaintext: ByteArray): Frame {
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(session.sessionKey, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(destHostPort + session.streamId + nonce)
        return Frame(nonce, cipher.doFinal(plaintext))
    }

    fun decrypt(session: Session, destHostPort: ByteArray, frame: Frame): AppResult<ByteArray> {
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(session.sessionKey, "AES"),
                GCMParameterSpec(128, frame.nonce),
            )
            cipher.updateAAD(destHostPort + session.streamId + frame.nonce)
            AppResult.Success(cipher.doFinal(frame.ciphertext))
        } catch (_: Exception) {
            AppResult.Failure("Relay frame authentication failed")
        }
    }

    /**
     * Discovery loop. Caller owns the coroutine.
     */
    suspend fun awaitNode(timeoutNotifyMs: Long = 15 * 60_000L, retryMs: Long = 5 * 60_000L) {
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
            delay(retryMs)
        }
    }

    private suspend fun pickNode(): InternetCapableNode? {
        val peers = tracker.internetCapable()
        val pool = peers.mapNotNull { peer ->
            val relayPk = peer.relayPublicKey ?: return@mapNotNull null
            if (relayPk.size != 32) return@mapNotNull null
            InternetCapableNode(
                meshId = peer.meshId,
                jurisdiction = peer.jurisdiction ?: "UN",
                bandwidthKbps = peer.bandwidthKbps,
                relayPort = 7777,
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
        private const val PENALTY_HIGH_RESISTANCE = 10
        private const val PENALTY_UNKNOWN = 50
        private const val PENALTY_NEUTRAL = 30
        private const val PENALTY_FOURTEEN_EYES = 60
        private const val PENALTY_FIVE_EYES = 85

        /**
         * Hard-reject AU exits (spec §14b Profile 3). Lower penalty = preferred.
         * Exposed for tests; not a complete legal database — self-reported by relay.
         */
        internal fun pickNode(pool: List<InternetCapableNode>): InternetCapableNode? {
            return pool
                .filter { it.relayPublicKey.size == 32 }
                .filterNot { it.jurisdiction.equals("AU", ignoreCase = true) }
                .minByOrNull { jurisdictionPenalty(it.jurisdiction) }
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
            null, "UN" -> PENALTY_UNKNOWN
            else -> PENALTY_NEUTRAL
        }
    }
}
