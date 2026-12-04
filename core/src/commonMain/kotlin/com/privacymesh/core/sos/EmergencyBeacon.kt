package com.privacymesh.core.sos

data class EmergencyBeacon(
    val latitude: Double?,
    val longitude: Double?,
    val altitude: Double?,
    val timestampMs: Long,
    val messageHash: ByteArray,
    val deviceId: ByteArray,
) {
    /** Pack into a 32-byte RF burst: meshId[16] || timestampBe[8] || hashPrefix[8]. */
    fun toBytes(): ByteArray {
        val out = ByteArray(BEACON_BYTES)
        val idn = minOf(deviceId.size, DEVICE_ID_LEN)
        System.arraycopy(deviceId, 0, out, 0, idn)
        var ts = timestampMs
        for (i in TIMESTAMP_LEN - 1 downTo 0) {
            out[DEVICE_ID_LEN + i] = (ts and 0xFFL).toByte()
            ts = ts ushr 8
        }
        val hn = minOf(messageHash.size, HASH_PREFIX_LEN)
        System.arraycopy(messageHash, 0, out, DEVICE_ID_LEN + TIMESTAMP_LEN, hn)
        return out
    }

    companion object {
        const val BEACON_BYTES = 32
        private const val DEVICE_ID_LEN = 16
        private const val TIMESTAMP_LEN = 8
        private const val HASH_PREFIX_LEN = 8
    }
}
