package com.privacymesh.core.relay

/**
 * Peer that advertised INTERNET_CAPABLE in its announce.
 */
data class InternetCapableNode(
    val meshId: ByteArray,
    val jurisdiction: String,
    val bandwidthKbps: Int,
    val relayPort: Int,
    val relayPublicKey: ByteArray,
    val lastSeenMs: Long,
    val rfHops: Int,
)
