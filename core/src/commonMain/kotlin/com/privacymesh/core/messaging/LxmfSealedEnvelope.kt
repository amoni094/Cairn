package com.privacymesh.core.messaging

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.crypto.HkdfSha256
import com.privacymesh.core.util.AppResult
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Sealed LXMF envelope. No type tag on the mix wire — the 0xA1 version byte lives
 * only inside the innermost Sphinx payload (§7.3).
 *
 * Key agreement: X25519(senderPrivate, recipientPublicKey) → shared secret → HKDF.
 * NOT a concatenation of two public keys. Callers must supply the sender's
 * X25519 private key (from KeyManager) and the recipient's announced X25519 public key.
 */
@Singleton
class LxmfSealedEnvelope @Inject constructor() {

    data class Envelope(
        val ciphertext: ByteArray,
        val nonce: ByteArray,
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
                val ct = aeadEncrypt(key, nonce, plaintext, AAD)
                AppResult.Success(Envelope(ct, nonce))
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
     * Open a sealed envelope using the recipient's X25519 [recipientPrivate] key
     * and the sender's announced X25519 [senderPublic] key.
     */
    fun open(
        senderPublic: ByteArray,
        recipientPrivate: ByteArray,
        envelope: Envelope,
    ): AppResult<ByteArray> {
        if (envelope.nonce.size != NONCE_LEN) {
            return AppResult.Failure("Sealed envelope nonce must be $NONCE_LEN bytes")
        }
        val ss = Curve25519.sharedSecret(recipientPrivate, senderPublic)
            ?: return AppResult.Failure("X25519 rejected sender public key")
        return try {
            val key = HkdfSha256.derive(ss, INFO, SESSION_KEY_LEN)
            try {
                AppResult.Success(aeadDecrypt(key, envelope.nonce, envelope.ciphertext, AAD))
            } finally {
                key.fill(0)
            }
        } catch (_: Exception) {
            AppResult.Failure("Sealed envelope authentication failed")
        } finally {
            ss.fill(0)
        }
    }

    fun encode(envelope: Envelope): ByteArray = byteArrayOf(VERSION) + envelope.nonce + envelope.ciphertext

    fun decode(wire: ByteArray): AppResult<Envelope> {
        if (wire.size < VERSION_LEN + NONCE_LEN + GCM_TAG_LEN) return AppResult.Failure("Envelope too short")
        if (wire[0] != VERSION) return AppResult.Failure("Unknown sealed LXMF version")
        val nonce = wire.copyOfRange(VERSION_LEN, VERSION_LEN + NONCE_LEN)
        val ct = wire.copyOfRange(VERSION_LEN + NONCE_LEN, wire.size)
        return AppResult.Success(Envelope(ct, nonce))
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
        private const val VERSION: Byte = 0xA1.toByte() // Lives inside Sphinx, never on the mix wire
        private const val VERSION_LEN = 1
        private const val X25519_LEN = 32
        private const val SESSION_KEY_LEN = 32
        private const val NONCE_LEN = 12
        private const val GCM_TAG_LEN = 16
        private const val GCM_TAG_BITS = 128
        private const val INFO = "lxmf-sealed-v1"
        private val AAD = byteArrayOf(VERSION)
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val AES = "AES"
    }
}
