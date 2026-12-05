package com.privacymesh.core.network

import com.privacymesh.core.routing.BearerType

/**
 * MIX_CAPABLE / INTERNET_CAPABLE view of a peer announce. Internet-only nodes
 * are never mix-capable.
 */
data class MixCapablePeer(
    val meshId: ByteArray,
    val mixPublicKey: ByteArray,
    val isMixCapable: Boolean,
    val isInternetCapable: Boolean = false,
    val interfaceIsRf: Boolean,
    val lastSeenMs: Long,
    val jurisdiction: String? = null,
    val bandwidthKbps: Int = 0,
    val relayPublicKey: ByteArray? = null,
    val inboundBearer: BearerType = BearerType.WIFI_LAN,
    val rfNeighbourhood: String? = null,
    /** Invite-voucher lineage; null until announces carry it. */
    val inviteLineage: String? = null,
    val signatureValid: Boolean = false,
    val isRfBearer: Boolean = false,
    val firstSeenMs: Long = 0L,
    val seenCount: Int = 1,
    val signPublicKey: ByteArray? = null,
)
