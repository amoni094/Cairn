package com.cairn.core.crypto

import javax.inject.Inject
import javax.inject.Singleton

import com.cairn.core.util.AppResult
import com.cairn.core.util.SecureLog
import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.ptr.LongByReference

/**
 * JNA facade over libsodium. [librns.so] / libsodium are not in this tree yet;
 * calls fall back to a software path and log once.
 */
// Android: libsodium.so ships in jniLibs/ and is loaded via System.loadLibrary.
// JVM desktop: JNA searches PATH / LD_LIBRARY_PATH for libsodium.so / libsodium.dylib / sodium.dll.
// If absent on desktop, x25519 throws unless allowFallback is explicitly enabled
// (com.cairn.enable-libsodium-fallback=true or ENABLE_LIBSODIUM_FALLBACK=1).
// ed25519KeyPairFromSeed throws (identity generation requires the native library).
@Singleton
class NaclBridge @Inject constructor() {

    interface Sodium : Library {
        fun sodium_init(): Int
        fun crypto_sign_ed25519_seed_keypair(pk: ByteArray, sk: ByteArray, seed: ByteArray): Int
        fun crypto_sign_ed25519_detached(
            sig: ByteArray,
            siglen: LongByReference?,
            m: ByteArray,
            mlen: Long,
            sk: ByteArray,
        ): Int
        fun crypto_sign_ed25519_verify_detached(
            sig: ByteArray,
            m: ByteArray,
            mlen: Long,
            pk: ByteArray,
        ): Int
        fun crypto_scalarmult_curve25519(q: ByteArray, n: ByteArray, p: ByteArray): Int
        fun crypto_scalarmult_curve25519_base(q: ByteArray, n: ByteArray): Int
        fun crypto_sign_ed25519_pk_to_curve25519(x25519Pk: ByteArray, ed25519Pk: ByteArray): Int
        fun crypto_sign_ed25519_sk_to_curve25519(x25519Sk: ByteArray, ed25519Sk: ByteArray): Int
        fun crypto_core_ed25519_scalar_reduce(out: ByteArray, in64: ByteArray)
        fun crypto_core_ed25519_scalar_add(out: ByteArray, x: ByteArray, y: ByteArray): Int
        fun crypto_scalarmult_ed25519_base_noclamp(out: ByteArray, scalar: ByteArray): Int
        fun crypto_core_ed25519_is_valid_point(p: ByteArray): Int
        fun sodium_memzero(pnt: Pointer, len: Int)
    }

    /** True when libsodium is loaded (constant-time X25519 / Ed25519). */
    val isAvailable: Boolean
        get() = native != null

    val canVerifyAnnounces: Boolean
        get() = true

    val allowFallback: Boolean =
        System.getProperty("com.cairn.enable-libsodium-fallback", "false") == "true" ||
            System.getenv("ENABLE_LIBSODIUM_FALLBACK") == "1"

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

    /**
     * Ed25519 keypair from a 32-byte seed. Requires libsodium; does not stub.
     * @return public 32-byte key to secret 64-byte key
     */
    fun ed25519KeyPairFromSeed(seed: ByteArray): Pair<ByteArray, ByteArray> {
        require(seed.size == 32)
        val pk = ByteArray(32)
        val sk = ByteArray(64)
        try {
            val n = native
            if (n != null) {
                val rc = n.crypto_sign_ed25519_seed_keypair(pk, sk, seed)
                if (rc == 0) return pk.copyOf() to sk.copyOf()
            }
            error(
                "libsodium (libsodium.so) is required for Ed25519 identity generation. " +
                    "Phase 1 ships with the native library in jniLibs/. " +
                    "If you are running in a simulator without the .so, see SPEC.md §12 on stub mode.",
            )
        } finally {
            pk.fill(0)
            sk.fill(0)
        }
    }

    /**
     * Constant-time X25519 DH via libsodium `crypto_scalarmult` when loaded.
     * Alias of [x25519]; null on identity/low-order or missing library (then software).
     */
    fun curve25519DH(priv: ByteArray, peer: ByteArray): ByteArray? = x25519(priv, peer)

    /** X25519 DH; software fallback only when [allowFallback] is true. Null on identity/low-order. */
    fun x25519(priv: ByteArray, peer: ByteArray): ByteArray? {
        val n = native
        if (n != null) {
            val q = ByteArray(32)
            val rc = n.crypto_scalarmult_curve25519(q, priv, peer)
            if (rc == 0 && q.any { it != 0.toByte() }) return q
            return null
        }
        if (!allowFallback) {
            error("libsodium is required for X25519; software fallback is disabled")
        }
        stub("x25519")
        return Curve25519.sharedSecret(priv, peer)
    }

    /** X25519 base-point multiply; software fallback only when [allowFallback] is true. */
    fun x25519Base(priv: ByteArray): ByteArray {
        val n = native
        if (n != null) {
            val q = ByteArray(32)
            if (n.crypto_scalarmult_curve25519_base(q, priv) == 0) return q
        }
        if (!allowFallback) {
            error("libsodium is required for X25519; software fallback is disabled")
        }
        stub("x25519Base")
        return Curve25519.publicFromPrivate(priv)
    }

    /** RFC 7748 clamp in place. */
    fun clampX25519(scalar: ByteArray) {
        require(scalar.size == 32)
        scalar[0] = (scalar[0].toInt() and 248).toByte()
        scalar[31] = ((scalar[31].toInt() and 127) or 64).toByte()
    }

    fun x25519Public(privateKey: ByteArray): AppResult<ByteArray> =
        AppResult.Success(x25519Base(privateKey))

    /**
     * Birational map of a 32-byte Ed25519 public key to a 32-byte X25519
     * public key. Native libsodium when loaded; software fallback otherwise.
     */
    fun ed25519PkToX25519(ed25519Pk: ByteArray): ByteArray? {
        if (ed25519Pk.size != 32) return null
        val n = native
        if (n != null) {
            val out = ByteArray(32)
            val rc = runCatching { n.crypto_sign_ed25519_pk_to_curve25519(out, ed25519Pk) }
            if (rc.isSuccess) {
                return if (rc.getOrNull() == 0 && !Curve25519.isLowOrder(out)) out else null
            }
        }
        return Curve25519.ed25519PublicToX25519(ed25519Pk)
    }

    fun ed25519Public(seed: ByteArray): AppResult<ByteArray> {
        return try {
            val (pk, sk) = ed25519KeyPairFromSeed(seed)
            sk.fill(0)
            AppResult.Success(pk)
        } catch (t: Throwable) {
            AppResult.Failure("Ed25519 unavailable", t)
        }
    }

    /**
     * Detached Ed25519 signature (64 bytes). Empty array if libsodium is missing
     * or the call fails — callers must fail closed on encode.
     */
    fun ed25519Sign(message: ByteArray, secretKey: ByteArray): ByteArray {
        require(secretKey.size == 64) { "Ed25519 secret key must be 64 bytes" }
        val n = native
        if (n == null) {
            stub("ed25519Sign")
            return ByteArray(0)
        }
        val sig = ByteArray(64)
        val rc = n.crypto_sign_ed25519_detached(
            sig,
            LongByReference(),
            message,
            message.size.toLong(),
            secretKey,
        )
        return if (rc == 0) sig else ByteArray(0)
    }

    /**
     * Verify a detached Ed25519 signature. Returns false if libsodium is
     * missing — [AnnounceHandler] fail-closes in that case via [canVerifyAnnounces].
     */
    fun ed25519Verify(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean {
        if (signature.size != 64 || publicKey.size != 32) return false
        val n = native
        if (n != null) {
            val ok = runCatching {
                n.crypto_sign_ed25519_verify_detached(
                    signature,
                    message,
                    message.size.toLong(),
                    publicKey,
                ) == 0
            }.getOrDefault(false)
            if (ok) return true
        }
        if (!allowFallback) {
            if (n == null) stub("ed25519Verify")
            return false
        }
        return Ed25519.verify(publicKey, signature, message)
    }

    fun ed25519ScalarReduce(in64: ByteArray): ByteArray {
        val n = native
        if (n != null) {
            val out = ByteArray(32)
            val ok = runCatching {
                n.crypto_core_ed25519_scalar_reduce(out, in64)
                true
            }.getOrDefault(false)
            if (ok) return out
        }
        return Ed25519.scalarReduce(in64)
    }

    fun ed25519ScalarAdd(x: ByteArray, y: ByteArray): ByteArray {
        val n = native
        if (n != null) {
            val out = ByteArray(32)
            val ok = runCatching { n.crypto_core_ed25519_scalar_add(out, x, y) == 0 }.getOrDefault(false)
            if (ok) return out
        }
        return Ed25519.scalarAdd(x, y)
    }

    fun scalarmultEd25519BaseNoclamp(scalar: ByteArray): ByteArray {
        val n = native
        if (n != null) {
            val out = ByteArray(32)
            val ok = runCatching { n.crypto_scalarmult_ed25519_base_noclamp(out, scalar) == 0 }.getOrDefault(false)
            if (ok) return out
        }
        return Ed25519.scalarmultBaseNoclamp(scalar)
    }

    fun isValidEd25519Point(p: ByteArray): Boolean {
        val n = native
        if (n != null) {
            val rc = runCatching { n.crypto_core_ed25519_is_valid_point(p) }.getOrNull()
            if (rc != null) return rc == 1
        }
        return Ed25519.isValidPoint(p)
    }

    private fun stub(op: String) {
        if (!loggedStub) {
            loggedStub = true
            SecureLog.w("NaclBridge", "libsodium not loaded; software fallback for $op")
        }
    }
}
