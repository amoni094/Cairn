package com.privacymesh.core.messaging

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.crypto.HkdfSha256
import com.privacymesh.core.util.AppResult
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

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
        if (recipientPublic.size != 32 || senderPrivate.size != 32) {
            return AppResult.Failure("Sealed envelope requires 32-byte X25519 keys")
        }
        val ss = Curve25519.sharedSecret(senderPrivate, recipientPublic)
            ?: return AppResult.Failure("X25519 rejected recipient public key (low-order or identity)")
        return try {
            val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
            val key = HkdfSha256.derive(ss, INFO, 32)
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
        val ss = Curve25519.sharedSecret(recipientPrivate, senderPublic)
            ?: return AppResult.Failure("X25519 rejected sender public key")
        return try {
            val key = HkdfSha256.derive(ss, INFO, 32)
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
        if (wire.size < 1 + 12 + 16) return AppResult.Failure("Envelope too short")
        if (wire[0] != VERSION) return AppResult.Failure("Unknown sealed LXMF version")
        val nonce = wire.copyOfRange(1, 13)
        val ct = wire.copyOfRange(13, wire.size)
        return AppResult.Success(Envelope(ct, nonce))
    }

    private fun aeadEncrypt(key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plain)
    }

    private fun aeadDecrypt(key: ByteArray, nonce: ByteArray, ct: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ct)
    }

    companion object {
        private const val VERSION: Byte = 0xA1.toByte()  // Lives inside Sphinx, never on the mix wire
        private const val INFO = "lxmf-sealed-v1"
        private val AAD = byteArrayOf(0xA1.toByte())
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
