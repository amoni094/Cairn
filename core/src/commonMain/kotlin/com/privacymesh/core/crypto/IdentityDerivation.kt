package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.wipe
import java.security.MessageDigest

/**
 * Shared HKDF/hash steps used by every KeyManager actual.
 * Seed must be 32 bytes; callers wipe returned private material.
 */
internal object IdentityDerivation {
    const val SEED_BYTES = 32
    const val PASSPHRASE_BYTES = 32
    const val MESH_ID_BYTES = 16

    /**
     * Stable 32-byte LXMF sealing pin: birational Ed25519→X25519 map of
     * [signPk]. Matches [x25519Private] / [x25519Public] for the same seed.
     * Null if the point is unusable (wrong length, y=1, low-order).
     */
    fun identityX25519FromSignPk(signPk: ByteArray): ByteArray? =
        Curve25519.ed25519PublicToX25519(signPk)

    /**
     * Ed25519-seed → X25519 scalar: SHA-512(seed)[0:32] then RFC 7748 clamp
     * (libsodium `crypto_sign_ed25519_sk_to_curve25519`). Caller wipes the result.
     */
    fun x25519Private(seed: ByteArray, nacl: NaclBridge): AppResult<ByteArray> {
        if (seed.size != SEED_BYTES) {
            return AppResult.Failure("identity seed is not 32 bytes")
        }
        val hashed = MessageDigest.getInstance("SHA-512").digest(seed)
        val raw = hashed.copyOf(SEED_BYTES)
        hashed.wipe()
        nacl.clampX25519(raw)
        return AppResult.Success(raw)
    }

    fun x25519Public(privateKey: ByteArray, nacl: NaclBridge): AppResult<ByteArray> =
        nacl.x25519Public(privateKey)

    /** First [MESH_ID_BYTES] of SHA-256([ed25519Public]). */
    fun meshId(ed25519Public: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256").digest(ed25519Public)
        val id = digest.copyOf(MESH_ID_BYTES)
        digest.wipe()
        return id
    }
}
