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
    const val INFO_X25519 = "x25519-dh-v1"
    const val INFO_IDENTITY_X25519 = "identity-x25519-v1"

    /**
     * Stable 32-byte LXMF sealing pin derived from the long-term Ed25519
     * public key. Not the rotating mix-epoch X25519 key.
     */
    fun identityX25519FromSignPk(signPk: ByteArray): ByteArray =
        HkdfSha256.derive(ikm = signPk, info = INFO_IDENTITY_X25519, length = SEED_BYTES)

    /** HKDF-SHA256(seed, info=[INFO_X25519]) then RFC 7748 clamp. Caller wipes the result. */
    fun x25519Private(seed: ByteArray, nacl: NaclBridge): AppResult<ByteArray> {
        if (seed.size != SEED_BYTES) {
            return AppResult.Failure("identity seed is not 32 bytes")
        }
        val raw = HkdfSha256.derive(ikm = seed, info = INFO_X25519, length = SEED_BYTES)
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
