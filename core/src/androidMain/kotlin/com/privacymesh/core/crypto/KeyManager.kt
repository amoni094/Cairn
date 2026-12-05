package com.privacymesh.core.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.wipe
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore AES-256-GCM wrapping of identity seed and SQLCipher passphrase.
 *
 * Blobs live under [filesDirPath]. The wrapping key never leaves Keystore.
 * User-authentication is not required so the daemon can unwrap unattended;
 * a stolen unlocked device is therefore in-scope.
 */
actual class KeyManager actual constructor(
    private val nacl: NaclBridge,
    filesDirPath: String,
) {
    private val filesDir = File(filesDirPath)

    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    @Volatile
    private var cachedPassphrase: ByteArray? = null

    @Volatile
    private var cachedMixPublic: ByteArray? = null

    private val rotationListeners = java.util.concurrent.CopyOnWriteArrayList<suspend () -> Unit>()

    private fun wrappingKey(): SecretKey {
        if (keyStore.containsAlias(ALIAS_WRAP)) {
            val entry = keyStore.getEntry(ALIAS_WRAP, null)
            check(entry is KeyStore.SecretKeyEntry) { "wrap alias is not a secret key" }
            return entry.secretKey
        }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(
                ALIAS_WRAP,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(AES_KEY_BITS)
                .setUserAuthenticationRequired(false)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return gen.generateKey()
    }

    private fun wrap(plain: ByteArray, file: File): AppResult<Unit> {
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, wrappingKey())
            val iv = cipher.iv
            val ciphertext = cipher.doFinal(plain)
            val out = ByteArray(iv.size + ciphertext.size)
            System.arraycopy(iv, 0, out, 0, iv.size)
            System.arraycopy(ciphertext, 0, out, iv.size, ciphertext.size)
            file.parentFile?.mkdirs()
            file.writeBytes(out)
            out.wipe()
            AppResult.Success(Unit)
        } catch (t: Throwable) {
            AppResult.Failure("keystore wrap failed", t)
        }
    }

    private fun unwrap(file: File, expectedSize: Int): AppResult<ByteArray> {
        if (!file.exists()) {
            return AppResult.Failure("wrapped blob missing")
        }
        val packed = file.readBytes()
        if (packed.size <= GCM_IV_BYTES) {
            packed.wipe()
            return AppResult.Failure("wrapped blob truncated")
        }
        val iv = packed.copyOfRange(0, GCM_IV_BYTES)
        val ciphertext = packed.copyOfRange(GCM_IV_BYTES, packed.size)
        packed.wipe()
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, wrappingKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            val plain = cipher.doFinal(ciphertext)
            if (plain.size != expectedSize) {
                plain.wipe()
                AppResult.Failure("unwrapped length mismatch")
            } else {
                AppResult.Success(plain)
            }
        } catch (e: AEADBadTagException) {
            AppResult.Failure("keystore unwrap auth failed", e)
        } catch (t: Throwable) {
            AppResult.Failure("keystore unwrap failed", t)
        } finally {
            iv.fill(0)
            ciphertext.fill(0)
        }
    }

    private fun unwrapOrCreate(file: File, size: Int): AppResult<ByteArray> {
        if (file.exists()) {
            return unwrap(file, size)
        }
        val fresh = ByteArray(size)
        SecureRandom().nextBytes(fresh)
        when (val w = wrap(fresh, file)) {
            is AppResult.Failure -> {
                fresh.wipe()
                return w
            }
            is AppResult.Success -> Unit
        }
        return AppResult.Success(fresh)
    }

    private fun seedFile(): File = File(filesDir, "identity.seed.wrapped")
    private fun passFile(): File = File(filesDir, "db.pass.wrapped")
    private fun mixFile(): File = File(filesDir, "mix.x25519.wrapped")

    private fun loadOrCreateMixPrivate(): AppResult<ByteArray> {
        val file = mixFile()
        if (file.exists()) {
            return unwrap(file, MIX_KEY_BYTES)
        }
        val fresh = ByteArray(MIX_KEY_BYTES)
        SecureRandom().nextBytes(fresh)
        nacl.clampX25519(fresh)
        when (val w = wrap(fresh, file)) {
            is AppResult.Failure -> {
                fresh.wipe()
                return w
            }
            is AppResult.Success -> {
                cachedMixPublic = nacl.x25519Base(fresh)
            }
        }
        return AppResult.Success(fresh)
    }

    private suspend fun notifyRotation() {
        rotationListeners.forEach {
            runCatching { it() }.onFailure { e ->
                SecureLog.e(TAG, "rotationListener threw", e)
            }
        }
    }

    private suspend fun <T> withSeed(block: (ByteArray) -> AppResult<T>): AppResult<T> {
        val seed = when (val r = unwrapOrCreate(seedFile(), IdentityDerivation.SEED_BYTES)) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return r
        }
        return try {
            block(seed)
        } finally {
            seed.wipe()
        }
    }

    actual suspend fun identityPublicKey(): AppResult<ByteArray> =
        withSeed { nacl.ed25519Public(it) }

    actual suspend fun identitySeed(): AppResult<ByteArray> =
        withSeed { AppResult.Success(it.copyOf()) }

    actual suspend fun identityX25519Private(): AppResult<ByteArray> =
        withSeed { IdentityDerivation.x25519Private(it, nacl) }

    actual suspend fun identityX25519Public(): AppResult<ByteArray> {
        val privateKey = when (val r = identityX25519Private()) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return r
        }
        return try {
            IdentityDerivation.x25519Public(privateKey, nacl)
        } finally {
            privateKey.wipe()
        }
    }

    actual suspend fun mixX25519Private(): AppResult<ByteArray> = loadOrCreateMixPrivate()

    actual fun mixX25519Public(): ByteArray {
        cachedMixPublic?.let { return it.copyOf() }
        val priv = when (val r = loadOrCreateMixPrivate()) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return ByteArray(MIX_KEY_BYTES)
        }
        return try {
            val pub = nacl.x25519Base(priv)
            cachedMixPublic = pub
            pub.copyOf()
        } finally {
            priv.wipe()
        }
    }

    actual suspend fun rotateMixKey(): AppResult<Unit> {
        val fresh = ByteArray(MIX_KEY_BYTES)
        SecureRandom().nextBytes(fresh)
        nacl.clampX25519(fresh)
        return try {
            when (val w = wrap(fresh, mixFile())) {
                is AppResult.Failure -> w
                is AppResult.Success -> {
                    cachedMixPublic = nacl.x25519Base(fresh)
                    notifyRotation()
                    SecureLog.i(TAG) { "mix epoch key rotated" }
                    AppResult.Success(Unit)
                }
            }
        } finally {
            fresh.wipe()
        }
    }

    actual suspend fun ed25519Sign(message: ByteArray): AppResult<ByteArray> =
        withSeed { seed ->
            try {
                val (pk, sk) = nacl.ed25519KeyPairFromSeed(seed)
                try {
                    val sig = nacl.ed25519Sign(message, sk)
                    if (sig.size != 64) {
                        AppResult.Failure("Ed25519 sign unavailable")
                    } else {
                        AppResult.Success(sig)
                    }
                } finally {
                    pk.wipe()
                    sk.wipe()
                }
            } catch (t: Throwable) {
                AppResult.Failure("Ed25519 sign failed", t)
            }
        }

    actual suspend fun meshId(): AppResult<ByteArray> {
        val pub = when (val r = identityPublicKey()) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return r
        }
        return try {
            AppResult.Success(IdentityDerivation.meshId(pub))
        } finally {
            pub.wipe()
        }
    }

    actual suspend fun databasePassphrase(): AppResult<ByteArray> {
        cachedPassphrase?.let { return AppResult.Success(it.copyOf()) }
        val pass = when (val r = unwrapOrCreate(passFile(), IdentityDerivation.PASSPHRASE_BYTES)) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return r
        }
        if (pass.all { it == 0.toByte() }) {
            pass.wipe()
            return AppResult.Failure("refusing zero SQLCipher passphrase")
        }
        cachedPassphrase = pass.copyOf()
        return AppResult.Success(pass)
    }

    actual fun wipeSessionKeys() {
        cachedPassphrase?.wipe()
        cachedPassphrase = null
        cachedMixPublic = null
    }

    actual fun registerRotationListener(fn: suspend () -> Unit) {
        rotationListeners += fn
    }

    actual suspend fun rotateIdentity(): AppResult<Unit> {
        wipeSessionKeys()
        val file = seedFile()
        if (file.exists()) {
            val overwrite = ByteArray(file.length().toInt().coerceAtLeast(1))
            SecureRandom().nextBytes(overwrite)
            file.writeBytes(overwrite)
            overwrite.wipe()
        }
        if (!file.delete() && file.exists()) {
            return AppResult.Failure("could not delete identity blob")
        }
        val fresh = ByteArray(IdentityDerivation.SEED_BYTES)
        SecureRandom().nextBytes(fresh)
        return try {
            when (val w = wrap(fresh, file)) {
                is AppResult.Failure -> w
                is AppResult.Success -> {
                    notifyRotation()
                    rotateMixKey()
                    SecureLog.i(TAG) { "identity rotated" }
                    AppResult.Success(Unit)
                }
            }
        } finally {
            fresh.wipe()
        }
    }

    companion object {
        private const val TAG = "KeyManager"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ALIAS_WRAP = "privacymesh_wrap"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val AES_KEY_BITS = 256
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val MIX_KEY_BYTES = 32
    }
}
