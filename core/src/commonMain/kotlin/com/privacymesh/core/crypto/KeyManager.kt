package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult

/**
 * Platform identity and SQLCipher-passphrase store.
 *
 * Each platform must wrap a 32-byte identity seed and a 32-byte database
 * passphrase with authenticated encryption, never writing plaintext key
 * material to disk. Android uses Android Keystore AES-256-GCM; JVM uses a
 * PKCS12 file (mode 0600) whose password is derived from an OS secret
 * service with a file-based fallback.
 *
 * Callers MUST wipe every ByteArray returned by [identityX25519Private]
 * and [databasePassphrase] with [com.privacymesh.core.util.wipe] after use.
 */
expect class KeyManager(nacl: NaclBridge, filesDirPath: String) {
    /**
     * 32-byte Ed25519 public key derived from the wrapped seed.
     * Requires libsodium; does not fabricate a stub identity.
     */
    suspend fun identityPublicKey(): AppResult<ByteArray>

    /**
     * 32-byte X25519 private scalar: SHA-512(seed)[0:32] RFC 7748 clamped
     * (Ed25519→X25519 secret conversion). Wipe after DH completes.
     */
    suspend fun identityX25519Private(): AppResult<ByteArray>

    /**
     * 32-byte X25519 public key matching [identityX25519Private].
     * Equals the birational map of [identityPublicKey].
     */
    suspend fun identityX25519Public(): AppResult<ByteArray>

    /**
     * Rotating mix-hop X25519 private scalar. Distinct from the identity key
     * so a mix compromise does not decrypt past hops. Wipe after use.
     */
    suspend fun mixX25519Private(): AppResult<ByteArray>

    /**
     * Current mix-hop X25519 public key (32 bytes). Announced as mixPublicKey.
     */
    fun mixX25519Public(): ByteArray

    /**
     * Generate a new mix X25519 pair, persist it, and notify rotation listeners
     * (replay-cache wipe). Called every 4 hours.
     */
    suspend fun rotateMixKey(): AppResult<Unit>

    /**
     * Detached Ed25519 signature over [message] using the identity seed.
     */
    suspend fun ed25519Sign(message: ByteArray): AppResult<ByteArray>

    /**
     * 16-byte RNS destination hash: first 16 bytes of SHA-256(Ed25519 public key).
     * Do not log this value.
     */
    suspend fun meshId(): AppResult<ByteArray>

    /** 32-byte identity seed. Caller MUST wipe. */
    suspend fun identitySeed(): AppResult<ByteArray>

    /**
     * 32-byte SQLCipher passphrase. Fail hard if unwrap fails — never return zeros.
     * Wipe after opening the database.
     */
    suspend fun databasePassphrase(): AppResult<ByteArray>

    /** Drop any cached passphrase. Called on daemon teardown. */
    fun wipeSessionKeys()

    /**
     * Register a callback invoked after a successful [rotateIdentity].
     * MeshDaemon wires [ReplayCache.wipeOnKeyRotation] here to avoid a KeyManager↔ReplayCache cycle.
     */
    fun registerRotationListener(fn: suspend () -> Unit)

    /**
     * Delete the identity seed blob so the next unwrap generates a new seed.
     * Registered rotation listeners (replay-cache wipe) run after a successful rotation.
     *
     * Identity rotation breaks linkability to past announces but does not unlink
     * old announces already recorded by passive observers.
     */
    suspend fun rotateIdentity(): AppResult<Unit>
}
