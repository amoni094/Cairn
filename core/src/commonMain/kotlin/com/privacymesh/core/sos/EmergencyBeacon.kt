package com.privacymesh.core.sos

import com.privacymesh.core.crypto.HkdfSha256

data class EmergencyBeacon(
    val latitude: Double?,
    val longitude: Double?,
    val altitude: Double?,
    val timestampMs: Long,
    val messageHash: ByteArray,
    val deviceId: ByteArray,
) {
    /** Pack into a 32-byte RF burst: sosId[16] || timestampBe[8] || hashPrefix[8]. */
    fun toBytes(): ByteArray {
        val out = ByteArray(BEACON_BYTES)
        val sosId = HkdfSha256.derive(deviceId, SOS_ID_INFO, DEVICE_ID_LEN)
        sosId.copyInto(out, destinationOffset = 0, startIndex = 0, endIndex = DEVICE_ID_LEN)
        sosId.fill(0)
        var ts = timestampMs
        for (i in TIMESTAMP_LEN - 1 downTo 0) {
            out[DEVICE_ID_LEN + i] = (ts and 0xFFL).toByte()
            ts = ts ushr 8
        }
        val hn = minOf(messageHash.size, HASH_PREFIX_LEN)
        if (hn > 0) {
            messageHash.copyInto(
                out,
                destinationOffset = DEVICE_ID_LEN + TIMESTAMP_LEN,
                startIndex = 0,
                endIndex = hn,
            )
        }
        return out
    }

    companion object {
        const val BEACON_BYTES = 32
        private const val DEVICE_ID_LEN = 16
        private const val TIMESTAMP_LEN = 8
        private const val HASH_PREFIX_LEN = 8
        private const val SOS_ID_INFO = "sos-beacon-v1"
    }
}
