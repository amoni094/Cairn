package com.privacymesh.core.messaging

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.crypto.HkdfSha256
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.util.AppResult
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Sealed LXMF envelope. No type tag on the mix wire — the version byte lives
 * only inside the innermost Sphinx payload (§7.3).
 *
 * v1 (0xA1): static-static X25519(senderPrivate, recipientPublic) → HKDF
 * `"lxmf-sealed-v1"`. Kept for open() of already-queued envelopes.
 *
 * v2 (0xA2): ephemeral-static DH for one-way PFS. Sender generates a fresh
 * X25519 key per message; compromise of the sender identity key does not
 * decrypt past envelopes. New sends use [sealV2].
 *
 * Key agreement is always Curve25519.sharedSecret(private, peerPublic), never
 * a concatenation of public keys.
 */
@Singleton
class LxmfSealedEnvelope @Inject constructor() {

    data class Envelope(
        val ciphertext: ByteArray,
        val nonce: ByteArray,
        val isV2: Boolean = false,
    )

    /**
     * Seal a plaintext message for [recipientPublic] using the sender's X25519
     * [senderPrivate] key. The shared secret is derived via X25519 DH.
     */
    fun seal(
        recipientPublic: ByteArray,
        senderPrivate: ByteArray,
        plaintext: ByteArray,
    ): AppResult<Envelope> {
        if (recipientPublic.size != X25519_LEN || senderPrivate.size != X25519_LEN) {
            return AppResult.Failure("Sealed envelope requires 32-byte X25519 keys")
        }
        val ss = Curve25519.sharedSecret(senderPrivate, recipientPublic)
            ?: return AppResult.Failure("X25519 rejected recipient public key (low-order or identity)")
        return try {
            val nonce = ByteArray(NONCE_LEN).also { SecureRandom().nextBytes(it) }
            val key = HkdfSha256.derive(ss, INFO, SESSION_KEY_LEN)
            try {
                val padded = padToNextBucket(plaintext)
                val ct = aeadEncrypt(key, nonce, padded, AAD)
                AppResult.Success(Envelope(ct, nonce, isV2 = false))
            } finally {
                key.fill(0)
            }
        } catch (_: Exception) {
            AppResult.Failure("Failed to seal LXMF envelope")
        } finally {
            ss.fill(0)
        }
    }

    /**
     * Seal with a fresh X25519 ephemeral (ephemeral-static DH). No sender
     * identity private key is used. Envelope.ciphertext is eph_pub || AES-GCM ct.
     */
    fun sealV2(
        recipientPublic: ByteArray,
        plaintext: ByteArray,
    ): AppResult<Envelope> {
        if (recipientPublic.size != X25519_LEN) {
            return AppResult.Failure("Sealed envelope requires 32-byte X25519 keys")
        }
        val ephPriv = Curve25519.generatePrivate()
        val ephPub = Curve25519.publicFromPrivate(ephPriv)
        return try {
            val ss = Curve25519.sharedSecret(ephPriv, recipientPublic)
                ?: return AppResult.Failure("X25519 rejected recipient public key (low-order or identity)")
            try {
                val info = INFO_V2_PREFIX.encodeToByteArray() + recipientPublic
                val nonce = ByteArray(NONCE_LEN).also { SecureRandom().nextBytes(it) }
                val key = HkdfSha256.derive(ss, info, SESSION_KEY_LEN)
                try {
                    val aad = byteArrayOf(VERSION_V2) + ephPub
                    val padded = padToNextBucket(plaintext)
                    val ct = aeadEncrypt(key, nonce, padded, aad)
                    AppResult.Success(Envelope(ephPub + ct, nonce, isV2 = true))
                } finally {
                    key.fill(0)
                }
            } finally {
                ss.fill(0)
            }
        } catch (_: Exception) {
            AppResult.Failure("Failed to seal LXMF envelope")
        } finally {
            ephPriv.fill(0)
        }
    }

    /**
     * Open a sealed envelope using the recipient's X25519 [recipientPrivate] key
     * and the sender's announced X25519 [senderPublic] key.
     */
    fun open(
        senderPublic: ByteArray,
        recipientPrivate: ByteArray,
        envelope: Envelope,
    ): AppResult<ByteArray> {
        if (envelope.isV2) return openV2(recipientPrivate, envelope)
        if (envelope.nonce.size != NONCE_LEN) {
            return AppResult.Failure("Sealed envelope nonce must be $NONCE_LEN bytes")
        }
        val ss = Curve25519.sharedSecret(recipientPrivate, senderPublic)
            ?: return AppResult.Failure("X25519 rejected sender public key")
        return try {
            val key = HkdfSha256.derive(ss, INFO, SESSION_KEY_LEN)
            try {
                AppResult.Success(unpad(aeadDecrypt(key, envelope.nonce, envelope.ciphertext, AAD)))
            } finally {
                key.fill(0)
            }
        } catch (_: Exception) {
            AppResult.Failure("Sealed envelope authentication failed")
        } finally {
            ss.fill(0)
        }
    }

    /**
     * Open a v2 envelope. Recipient public is derived from [recipientPrivate]
     * so HKDF info matches the sender (`"lxmf-sealed-v2" || recipientPublic`).
     */
    fun openV2(
        recipientPrivate: ByteArray,
        envelope: Envelope,
    ): AppResult<ByteArray> {
        if (envelope.nonce.size != NONCE_LEN) {
            return AppResult.Failure("Sealed envelope nonce must be $NONCE_LEN bytes")
        }
        if (envelope.ciphertext.size < EPH_LEN + GCM_TAG_LEN) {
            return AppResult.Failure("Envelope too short")
        }
        if (recipientPrivate.size != X25519_LEN) {
            return AppResult.Failure("Sealed envelope requires 32-byte X25519 keys")
        }
        val ephPub = envelope.ciphertext.copyOf(EPH_LEN)
        val ct = envelope.ciphertext.copyOfRange(EPH_LEN, envelope.ciphertext.size)
        val recipientPublic = Curve25519.publicFromPrivate(recipientPrivate)
        val ss = Curve25519.sharedSecret(recipientPrivate, ephPub)
            ?: return AppResult.Failure("X25519 rejected ephemeral public key")
        return try {
            val info = INFO_V2_PREFIX.encodeToByteArray() + recipientPublic
            val key = HkdfSha256.derive(ss, info, SESSION_KEY_LEN)
            try {
                val aad = byteArrayOf(VERSION_V2) + ephPub
                AppResult.Success(unpad(aeadDecrypt(key, envelope.nonce, ct, aad)))
            } finally {
                key.fill(0)
            }
        } catch (_: Exception) {
            AppResult.Failure("Sealed envelope authentication failed")
        } finally {
            ss.fill(0)
            ephPub.fill(0)
            recipientPublic.fill(0)
        }
    }

    fun encode(envelope: Envelope): ByteArray =
        if (envelope.isV2) {
            byteArrayOf(VERSION_V2) + envelope.ciphertext.copyOf(EPH_LEN) +
                envelope.nonce + envelope.ciphertext.copyOfRange(EPH_LEN, envelope.ciphertext.size)
        } else {
            byteArrayOf(VERSION) + envelope.nonce + envelope.ciphertext
        }

    fun decode(wire: ByteArray): AppResult<Envelope> {
        if (wire.isEmpty()) return AppResult.Failure("Envelope too short")
        return when (wire[0]) {
            VERSION -> {
                if (wire.size < VERSION_LEN + NONCE_LEN + GCM_TAG_LEN) {
                    return AppResult.Failure("Envelope too short")
                }
                val nonce = wire.copyOfRange(VERSION_LEN, VERSION_LEN + NONCE_LEN)
                val ct = wire.copyOfRange(VERSION_LEN + NONCE_LEN, wire.size)
                AppResult.Success(Envelope(ct, nonce, isV2 = false))
            }
            VERSION_V2 -> {
                if (wire.size < VERSION_LEN + EPH_LEN + NONCE_LEN + GCM_TAG_LEN) {
                    return AppResult.Failure("Envelope too short")
                }
                val eph = wire.copyOfRange(VERSION_LEN, VERSION_LEN + EPH_LEN)
                val nonceOff = VERSION_LEN + EPH_LEN
                val nonce = wire.copyOfRange(nonceOff, nonceOff + NONCE_LEN)
                val ct = wire.copyOfRange(nonceOff + NONCE_LEN, wire.size)
                AppResult.Success(Envelope(eph + ct, nonce, isV2 = true))
            }
            else -> AppResult.Failure("Unknown sealed LXMF version")
        }
    }

    /**
     * Hide plaintext length from the last Sphinx hop: AES-GCM ct is otherwise
     * exactly plain.size + GCM_TAG_LEN. Length-prefix then zero-pad to the
     * next bucket so trailing-zero payloads still round-trip.
     */
    private fun padToNextBucket(plain: ByteArray): ByteArray {
        // v2 wire = version + ephPub + nonce + GCM tag + padded plain must fit
        // in DEST_COVERED_LEN so the dest-MAC is not written over the GCM tag.
        val maxEncodedOverhead = VERSION_LEN + EPH_LEN + NONCE_LEN + GCM_TAG_LEN
        val maxPadded = SphinxLayer.DEST_COVERED_LEN - maxEncodedOverhead
        val needed = plain.size + 1
        if (needed > MAX_BUCKET) {
            throw IllegalArgumentException(
                "plaintext exceeds Sphinx dest-covered envelope ($MAX_BUCKET-byte bucket)",
            )
        }
        if (MAX_BUCKET > maxPadded) {
            throw IllegalArgumentException("LXMF bucket exceeds dest-covered length")
        }
        val buckets = intArrayOf(32, 64, MAX_BUCKET)
        val target = buckets.first { it >= needed }
        val out = ByteArray(target)
        out[0] = plain.size.toByte()
        plain.copyInto(out, 1)
        return out
    }

    private fun unpad(plain: ByteArray): ByteArray {
        if (plain.isEmpty()) return plain
        val n = plain[0].toInt() and 0xFF
        if (n + 1 > plain.size) return ByteArray(0)
        return plain.copyOfRange(1, 1 + n)
    }

    private fun aeadEncrypt(key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray =
        aead(key, nonce, Cipher.ENCRYPT_MODE, aad).doFinal(plain)

    private fun aeadDecrypt(key: ByteArray, nonce: ByteArray, ct: ByteArray, aad: ByteArray): ByteArray =
        aead(key, nonce, Cipher.DECRYPT_MODE, aad).doFinal(ct)

    private fun aead(key: ByteArray, nonce: ByteArray, mode: Int, aad: ByteArray): Cipher {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(mode, SecretKeySpec(key, AES), GCMParameterSpec(GCM_TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher
    }

    companion object {
        internal const val VERSION_V1: Byte = 0xA1.toByte() // Lives inside Sphinx, never on the mix wire
        private const val VERSION: Byte = VERSION_V1
        internal const val VERSION_V2: Byte = 0xA2.toByte()
        private const val VERSION_LEN = 1
        private const val X25519_LEN = 32
        private const val EPH_LEN = 32
        private const val SESSION_KEY_LEN = 32
        private const val NONCE_LEN = 12
        private const val GCM_TAG_LEN = 16
        private const val GCM_TAG_BITS = 128
        private const val INFO = "lxmf-sealed-v1"
        private const val INFO_V2_PREFIX = "lxmf-sealed-v2"
        private val AAD = byteArrayOf(VERSION)
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val AES = "AES"
        /** Largest pad bucket that fits DEST_COVERED_LEN with v2 overhead (61+96=157). */
        private const val MAX_BUCKET = 96
    }
}
