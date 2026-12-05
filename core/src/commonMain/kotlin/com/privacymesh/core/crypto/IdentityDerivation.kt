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

    private val EPOCH_DOMAIN = "pm-v3-epoch".toByteArray()
    private val NONCE_INFO = "pm-v3-nonce".toByteArray()

    fun epochDayBe4(epochDay: Int): ByteArray = byteArrayOf(
        ((epochDay ushr 24) and 0xFF).toByte(),
        ((epochDay ushr 16) and 0xFF).toByte(),
        ((epochDay ushr 8) and 0xFF).toByte(),
        (epochDay and 0xFF).toByte(),
    )

    fun identityPublicKeyFromSeed(identitySeed: ByteArray): ByteArray {
        val a = Ed25519.clampEd25519Scalar(Ed25519.sha512(identitySeed).copyOf(32))
        return Ed25519.scalarmultBaseNoclamp(a)
    }

    fun epochScalar(identitySeed: ByteArray, epochDay: Int): ByteArray {
        val a = Ed25519.clampEd25519Scalar(Ed25519.sha512(identitySeed).copyOf(32))
        val A = Ed25519.scalarmultBaseNoclamp(a)
        val domainInput = EPOCH_DOMAIN + A + epochDayBe4(epochDay)
        val h = Ed25519.scalarReduce(Ed25519.sha512(domainInput))
        return Ed25519.scalarAdd(a, h)
    }

    fun epochPublicKey(identitySeed: ByteArray, epochDay: Int): ByteArray {
        val aPrime = epochScalar(identitySeed, epochDay)
        return Ed25519.scalarmultBaseNoclamp(aPrime)
    }

    fun epochMeshId(epochPk: ByteArray): ByteArray =
        Ed25519.sha256(epochPk).copyOf(MESH_ID_BYTES)

    fun expectedEpochPk(signPk: ByteArray, epochDay: Int): ByteArray {
        val domainInput = EPOCH_DOMAIN + signPk + epochDayBe4(epochDay)
        val h = Ed25519.scalarReduce(Ed25519.sha512(domainInput))
        val hG = Ed25519.scalarmultBaseNoclamp(h)
        return Ed25519.pointAdd(signPk, hG) ?: error("expectedEpochPk: point add failed")
    }

    fun epochNonceSeed(identitySeed: ByteArray, epochDay: Int): ByteArray =
        HkdfSha256.derive(
            ikm = identitySeed,
            salt = ByteArray(32),
            info = NONCE_INFO + epochDayBe4(epochDay),
            length = 32,
        )

    fun epochSign(
        scalar: ByteArray,
        epochPk: ByteArray,
        nonceSeed: ByteArray,
        message: ByteArray,
    ): ByteArray = Ed25519.sign(scalar, epochPk, nonceSeed, message)
}
