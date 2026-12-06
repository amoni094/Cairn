package com.cairn.core.crypto

import com.github.javakeyring.Keyring
import com.cairn.core.util.SecureLog

/**
 * OS secret-service wrapper (macOS Keychain, Linux libsecret, Windows Credential
 * Manager) via java-keyring. Failures are logged without secrets and return null.
 * Callers refuse an unprotected master.key unless CAIRN_ALLOW_FILE_MASTER=1
 * opts into the 0600 file fallback.
 */
internal object OsKeychain {
    private const val TAG = "OsKeychain"
    private const val SERVICE = "com.cairn.desktop"

    fun get(slot: String): ByteArray? {
        return try {
            val keyring = Keyring.create()
            val stored = keyring.getPassword(SERVICE, account(slot)) ?: return null
            val bytes = hexToBytes(stored) ?: return null
            if (bytes.size != 32 || bytes.all { it == 0.toByte() }) {
                bytes.fill(0)
                null
            } else {
                bytes
            }
        } catch (t: Throwable) {
            SecureLog.w(TAG, "OS keychain unavailable")
            null
        }
    }

    fun set(slot: String, secret: ByteArray): Boolean {
        if (secret.size != 32 || secret.all { it == 0.toByte() }) return false
        return try {
            val keyring = Keyring.create()
            keyring.setPassword(SERVICE, account(slot), bytesToHex(secret))
            true
        } catch (t: Throwable) {
            SecureLog.w(TAG, "OS keychain store failed; using file fallback")
            false
        }
    }

    private fun account(slot: String): String =
        "pkcs12-master-" + Integer.toHexString(slot.hashCode())

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }

    private fun hexToBytes(hex: String): ByteArray? {
        if (hex.length != 64 || hex.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) {
            return null
        }
        return ByteArray(32) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
