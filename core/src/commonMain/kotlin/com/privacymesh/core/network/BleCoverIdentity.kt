package com.privacymesh.core.network

import com.privacymesh.core.crypto.HkdfSha256

/**
 * Deniable BLE advertisement identity.
 *
 * Advertised service UUID is the standard Battery Service (0x180F). The
 * data-channel characteristic UUID rotates daily via HKDF so a passive
 * scanner cannot enumerate mesh nodes from a stable custom UUID.
 * Service UUID rotates daily to prevent passive enumeration. Peers
 * negotiate using the LXMF announce handshake after connecting.
 */
object BleCoverIdentity {
    /** GATT Battery Service — looks like a common peripheral. */
    const val COVER_SERVICE_UUID = "0000180F-0000-1000-8000-00805F9B34FB"
    const val COVER_SERVICE_SHORT = "180F"
    const val DAY_MS = 86_400_000L
    private val MASTER = "privacymesh-ble-daily-v1".toByteArray(Charsets.US_ASCII)

    fun daysSinceEpoch(nowMs: Long = System.currentTimeMillis()): Long = nowMs / DAY_MS

    fun dailyCharacteristicUuid(nowMs: Long = System.currentTimeMillis()): String {
        val day = daysSinceEpoch(nowMs)
        val raw = HkdfSha256.derive(MASTER, "ble-uuid-$day", length = 16)
        try {
            raw[6] = ((raw[6].toInt() and 0x0f) or 0x40).toByte()
            raw[8] = ((raw[8].toInt() and 0x3f) or 0x80).toByte()
            return toUuidString(raw)
        } finally {
            raw.fill(0)
        }
    }

    internal fun toUuidString(bytes: ByteArray): String {
        require(bytes.size == 16)
        val hex = bytes.joinToString("") { b -> "%02x".format(b) }
        return buildString(36) {
            append(hex, 0, 8)
            append('-')
            append(hex, 8, 12)
            append('-')
            append(hex, 12, 16)
            append('-')
            append(hex, 16, 20)
            append('-')
            append(hex, 20, 32)
        }
    }
}
