package com.privacymesh.core.sos

data class EmergencyBeacon(
    val latitude: Double?,
    val longitude: Double?,
    val altitude: Double?,
    val timestampMs: Long,
    val messageHash: ByteArray,
    val deviceId: ByteArray,
)
