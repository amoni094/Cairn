package com.cairn.core.crypto

import com.cairn.core.util.AppResult
import com.cairn.core.util.SecureLog
import com.cairn.core.util.wipe
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import kotlin.io.path.exists

/**
 * JVM identity store. Secret keys live in a PKCS12 file at
 * `~/.config/cairn/keystore.p12` (mode 0600 on POSIX).
 *
 * The PKCS12 password is a 32-byte random secret stored in the OS keychain
 * (macOS Keychain, Linux libsecret, Windows Credential Manager). If the
 * keychain is unavailable, KeyManager throws unless CAIRN_ALLOW_FILE_MASTER=1
 * opts into a 0600 `master.key` file fallback.
 */
actual class KeyManager actual constructor(
    private val nacl: NaclBridge,
    filesDirPath: String,
) {
    private val configDir: File = File(
        filesDirPath.ifBlank { defaultConfigDir() },
    ).also { it.mkdirs() }

    private val keystoreFile = File(configDir, KEYSTORE_NAME)
    private val masterFile = File(configDir, MASTER_NAME)

    @Volatile
    private var cachedPassphrase: ByteArray? = null

    @Volatile
    private var cachedMaster: ByteArray? = null

    @Volatile
    private var cachedMixPublic: ByteArray? = null

    private val rotationListeners = java.util.concurrent.CopyOnWriteArrayList<suspend () -> Unit>()

    private fun defaultConfigDir(): String {
        val home = System.getProperty("user.home") ?: "."
        return File(home, ".config/cairn").absolutePath
    }

    private fun createOwnerOnlyFile(file: File) {
        if (file.exists()) {
            restrictOwnerOnly(file)
            return
        }
        file.parentFile?.mkdirs()
        try {
            Files.createFile(
                file.toPath(),
                PosixFilePermissions.asFileAttribute(
                    setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                ),
            )
        } catch (_: UnsupportedOperationException) {
            file.createNewFile()
            applyWindowsOwnerAcl(file)
        } catch (_: java.nio.file.FileAlreadyExistsException) {
            // raced; restrict below
        }
        restrictOwnerOnly(file)
    }

    private fun restrictOwnerOnly(file: File) {
        try {
            val path = file.toPath()
            if (path.exists()) {
                Files.setPosixFilePermissions(
                    path,
                    setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                )
            }
        } catch (_: UnsupportedOperationException) {
            applyWindowsOwnerAcl(file)
        }
    }

    private fun applyWindowsOwnerAcl(file: File) {
        val os = System.getProperty("os.name").orEmpty()
        if (!os.contains("win", ignoreCase = true)) {
            SecureLog.w(TAG, "could not set 0600 on keystore (non-POSIX FS)")
            return
        }
        try {
            val code = Runtime.getRuntime().exec(
                arrayOf("icacls", file.absolutePath, "/inheritance:r", "/grant:r", "OWNER:F"),
            ).waitFor()
            if (code != 0) {
                SecureLog.w(TAG, "icacls failed for key material file")
            }
        } catch (_: Throwable) {
            SecureLog.w(TAG, "icacls failed for key material file")
        }
    }

    private fun masterPassword(): CharArray {
        val bytes = loadOrCreateMaster()
        return try {
            CharArray(bytes.size) { i -> (bytes[i].toInt() and 0xFF).toChar() }
        } finally {
            bytes.wipe()
        }
    }

    private fun keychainSlot(): String = configDir.absolutePath

    private fun loadOrCreateMaster(): ByteArray {
        cachedMaster?.let { return it.copyOf() }
        OsKeychain.get(keychainSlot())?.let { fromChain ->
            cachedMaster = fromChain.copyOf()
            deleteMasterFileIfPresent()
            return fromChain
        }
        if (masterFile.exists()) {
            val fromFile = masterFile.readBytes()
            if (fromFile.size == MASTER_BYTES && fromFile.any { it != 0.toByte() }) {
                if (OsKeychain.set(keychainSlot(), fromFile)) {
                    deleteMasterFileIfPresent()
                } else {
                    refuseUnprotectedMaster()
                    restrictOwnerOnly(masterFile)
                }
                cachedMaster = fromFile.copyOf()
                return fromFile
            }
            fromFile.wipe()
        }
        val generated = ByteArray(MASTER_BYTES)
        SecureRandom().nextBytes(generated)
        if (!OsKeychain.set(keychainSlot(), generated)) {
            refuseUnprotectedMaster()
            persistMasterFile(generated)
        } else {
            deleteMasterFileIfPresent()
        }
        cachedMaster = generated.copyOf()
        return generated
    }

    private fun refuseUnprotectedMaster() {
        if (System.getenv("CAIRN_ALLOW_FILE_MASTER") == "1") {
            SecureLog.w(TAG, "OS keychain unavailable; CAIRN_ALLOW_FILE_MASTER=1 using 0600 master.key")
            return
        }
        SecureLog.e(TAG, "OS keychain unavailable; refusing unprotected master.key")
        error("OS keychain unavailable; refusing unprotected master.key")
    }

    private fun persistMasterFile(secret: ByteArray) {
        createOwnerOnlyFile(masterFile)
        FileOutputStream(masterFile).use { it.write(secret) }
        restrictOwnerOnly(masterFile)
    }

    private fun deleteMasterFileIfPresent() {
        if (!masterFile.exists()) return
        val scramble = ByteArray(masterFile.length().toInt().coerceAtLeast(1))
        SecureRandom().nextBytes(scramble)
        runCatching { masterFile.writeBytes(scramble) }
        scramble.wipe()
        if (!masterFile.delete()) {
            SecureLog.w(TAG, "could not remove master.key after keychain migrate")
        }
    }

    private fun loadOrCreateStore(): KeyStore {
        val store = KeyStore.getInstance("PKCS12")
        val password = masterPassword()
        try {
            if (keystoreFile.exists()) {
                keystoreFile.inputStream().use { store.load(it, password) }
            } else {
                store.load(null, password)
                persist(store, password)
            }
        } finally {
            password.fill('\u0000')
        }
        return store
    }

    private fun persist(store: KeyStore, password: CharArray) {
        createOwnerOnlyFile(keystoreFile)
        FileOutputStream(keystoreFile).use { out -> store.store(out, password) }
        restrictOwnerOnly(keystoreFile)
    }

    private fun unwrapOrCreate(alias: String, size: Int): AppResult<ByteArray> {
        return try {
            val store = loadOrCreateStore()
            val password = masterPassword()
            try {
                val key = store.getKey(alias, password)
                if (key is SecretKey) {
                    val encoded = key.encoded
                    if (encoded.size != size) {
                        encoded.wipe()
                        return AppResult.Failure("stored key length mismatch")
                    }
                    return AppResult.Success(encoded)
                }
                val encoded = ByteArray(size)
                SecureRandom().nextBytes(encoded)
                val entry = KeyStore.SecretKeyEntry(SecretKeySpec(encoded, "AES"))
                store.setEntry(alias, entry, KeyStore.PasswordProtection(password))
                persist(store, password)
                AppResult.Success(encoded)
            } finally {
                password.fill('\u0000')
            }
        } catch (t: Throwable) {
            AppResult.Failure("PKCS12 unwrap failed", t)
        }
    }

    private fun loadOrCreateMixPrivate(): AppResult<ByteArray> {
        return try {
            val store = loadOrCreateStore()
            val password = masterPassword()
            try {
                val key = store.getKey(ALIAS_MIX, password)
                if (key is SecretKey) {
                    val encoded = key.encoded
                    if (encoded.size != MIX_KEY_BYTES) {
                        encoded.wipe()
                        return AppResult.Failure("stored mix key length mismatch")
                    }
                    return AppResult.Success(encoded)
                }
                val encoded = ByteArray(MIX_KEY_BYTES)
                SecureRandom().nextBytes(encoded)
                nacl.clampX25519(encoded)
                val entry = KeyStore.SecretKeyEntry(SecretKeySpec(encoded, "AES"))
                store.setEntry(ALIAS_MIX, entry, KeyStore.PasswordProtection(password))
                persist(store, password)
                cachedMixPublic = nacl.x25519Base(encoded)
                AppResult.Success(encoded)
            } finally {
                password.fill('\u0000')
            }
        } catch (t: Throwable) {
            AppResult.Failure("PKCS12 mix unwrap failed", t)
        }
    }

    private suspend fun notifyRotation() {
        rotationListeners.forEach {
            runCatching { it() }.onFailure { e ->
                SecureLog.e(TAG, "rotationListener threw", e)
            }
        }
    }

    private suspend fun <T> withSeed(block: (ByteArray) -> AppResult<T>): AppResult<T> {
        val seed = when (val r = unwrapOrCreate(ALIAS_SEED, IdentityDerivation.SEED_BYTES)) {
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
            is AppResult.Failure -> error("mix key unwrap failed")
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
        return try {
            val store = loadOrCreateStore()
            val password = masterPassword()
            val fresh = ByteArray(MIX_KEY_BYTES)
            SecureRandom().nextBytes(fresh)
            nacl.clampX25519(fresh)
            try {
                store.setEntry(
                    ALIAS_MIX,
                    KeyStore.SecretKeyEntry(SecretKeySpec(fresh, "AES")),
                    KeyStore.PasswordProtection(password),
                )
                persist(store, password)
                cachedMixPublic = nacl.x25519Base(fresh)
            } finally {
                fresh.wipe()
                password.fill('\u0000')
            }
            notifyRotation()
            SecureLog.i(TAG) { "mix epoch key rotated" }
            AppResult.Success(Unit)
        } catch (t: Throwable) {
            AppResult.Failure("mix rotate failed", t)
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
        val pass = when (val r = unwrapOrCreate(ALIAS_DB, IdentityDerivation.PASSPHRASE_BYTES)) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return r
        }
        if (pass.all { it == 0.toByte() }) {
            pass.wipe()
            return AppResult.Failure("refusing zero database passphrase")
        }
        cachedPassphrase = pass.copyOf()
        return AppResult.Success(pass)
    }

    actual fun wipeSessionKeys() {
        cachedPassphrase?.wipe()
        cachedPassphrase = null
        cachedMaster?.wipe()
        cachedMaster = null
        cachedMixPublic = null
    }

    actual fun registerRotationListener(fn: suspend () -> Unit) {
        rotationListeners += fn
    }

    actual suspend fun rotateIdentity(): AppResult<Unit> {
        wipeSessionKeys()
        return try {
            val store = loadOrCreateStore()
            val password = masterPassword()
            val overwrite = ByteArray(IdentityDerivation.SEED_BYTES)
            SecureRandom().nextBytes(overwrite)
            try {
                if (store.containsAlias(ALIAS_SEED)) {
                    val scramble = KeyStore.SecretKeyEntry(SecretKeySpec(overwrite, "AES"))
                    store.setEntry(ALIAS_SEED, scramble, KeyStore.PasswordProtection(password))
                    persist(store, password)
                    store.deleteEntry(ALIAS_SEED)
                    persist(store, password)
                }
                SecureRandom().nextBytes(overwrite)
                store.setEntry(
                    ALIAS_SEED,
                    KeyStore.SecretKeyEntry(SecretKeySpec(overwrite, "AES")),
                    KeyStore.PasswordProtection(password),
                )
                persist(store, password)
            } finally {
                overwrite.wipe()
                password.fill('\u0000')
            }
            SecureLog.i(TAG) { "identity rotated" }
            notifyRotation()
            rotateMixKey()
            AppResult.Success(Unit)
        } catch (t: Throwable) {
            AppResult.Failure("rotate failed", t)
        }
    }

    companion object {
        private const val TAG = "KeyManager"
        private const val KEYSTORE_NAME = "keystore.p12"
        private const val MASTER_NAME = "master.key"
        private const val MASTER_BYTES = 32
        private const val ALIAS_SEED = "identity_seed"
        private const val ALIAS_DB = "db_passphrase"
        private const val ALIAS_MIX = "mix_x25519"
        private const val MIX_KEY_BYTES = 32
    }
}
