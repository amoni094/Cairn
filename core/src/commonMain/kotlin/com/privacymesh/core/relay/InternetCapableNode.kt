package com.privacymesh.core.relay

/**
 * Peer that advertised INTERNET_CAPABLE in its announce.
 *
 * @property meshId 16-byte mesh identifier.
 * @property jurisdiction ISO 3166-1 alpha-2 code, or `"UN"` when unknown.
 * @property bandwidthKbps Self-reported relay bandwidth.
 * @property relayPort TCP port the CONNECT-proxy listens on.
 * @property relayPublicKey 32-byte X25519 public key used for the session handshake.
 * @property lastSeenMs Epoch millis of the last announce.
 * @property rfHops Advertised RF hop count to this relay.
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
