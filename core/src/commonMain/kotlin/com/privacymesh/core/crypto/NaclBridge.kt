package com.privacymesh.core.crypto

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer

/**
 * JNA facade over libsodium. [librns.so] / libsodium are not in this tree yet;
 * calls fall back to a software path and log once.
 *
 * TODO: load sodium from jniLibs when the NDK artefact is published.
 */
@Singleton
class NaclBridge @Inject constructor() {

    interface Sodium : Library {
        fun sodium_init(): Int
        fun crypto_sign_ed25519_seed_keypair(pk: ByteArray, sk: ByteArray, seed: ByteArray): Int
        fun crypto_scalarmult_curve25519(q: ByteArray, n: ByteArray, p: ByteArray): Int
        fun crypto_scalarmult_curve25519_base(q: ByteArray, n: ByteArray): Int
        fun sodium_memzero(pnt: Pointer, len: Int)
    }

    @Volatile
    private var native: Sodium? = null

    @Volatile
    private var loggedStub = false

    init {
        native = try {
            runCatching { System.loadLibrary("sodium") }
            Native.load("sodium", Sodium::class.java).also { it.sodium_init() }
        } catch (_: Throwable) {
            null
        }
    }

    fun ed25519KeyPairFromSeed(seed: ByteArray): Pair<ByteArray, ByteArray> {
        require(seed.size == 32)
        val pk = ByteArray(32)
        val sk = ByteArray(64)
        val n = native
        if (n != null) {
            val rc = n.crypto_sign_ed25519_seed_keypair(pk, sk, seed)
            if (rc == 0) return pk to sk
        }
        // libsodium is required for real Ed25519; refuse to generate a fake identity.
        // Phase 1: throw at startup if sodium is absent so the user sees a clear error
        // rather than silently operating with a broken identity key.
        error(
            "libsodium (libsodium.so) is required for Ed25519 identity generation. " +
                "Phase 1 ships with the native library in jniLibs/. " +
                "If you are running in a simulator without the .so, see SPEC.md §12 on stub mode."
        )
    }

    fun x25519(priv: ByteArray, peer: ByteArray): ByteArray? {
        val n = native
        if (n != null) {
            val q = ByteArray(32)
            val rc = n.crypto_scalarmult_curve25519(q, priv, peer)
            if (rc == 0 && q.any { it != 0.toByte() }) return q
            return null
        }
        stub("x25519")
        return Curve25519.sharedSecret(priv, peer)
    }

    fun x25519Base(priv: ByteArray): ByteArray {
        val n = native
        if (n != null) {
            val q = ByteArray(32)
            if (n.crypto_scalarmult_curve25519_base(q, priv) == 0) return q
        }
        stub("x25519Base")
        return Curve25519.publicFromPrivate(priv)
    }

    fun clampX25519(scalar: ByteArray) {
        require(scalar.size == 32)
        scalar[0] = (scalar[0].toInt() and 248).toByte()
        scalar[31] = ((scalar[31].toInt() and 127) or 64).toByte()
    }

    fun x25519Public(privateKey: ByteArray): AppResult<ByteArray> {
        return AppResult.Success(x25519Base(privateKey))
    }

    fun ed25519Public(seed: ByteArray): AppResult<ByteArray> {
        return try {
            val pair = ed25519KeyPairFromSeed(seed)
            val pk = pair.first
            pair.second.fill(0)
            AppResult.Success(pk)
        } catch (t: Throwable) {
            AppResult.Failure("Ed25519 unavailable", t)
        }
    }

    private fun stub(op: String) {
        if (!loggedStub) {
            loggedStub = true
            SecureLog.w("NaclBridge", "libsodium not loaded; software fallback for $op")
        }
    }
}
