package com.privacymesh.core.db.entities

import com.privacymesh.core.routing.RoutingProfile

/**
 * One conversation with a peer. [peerMeshId] is unique.
 * [peerX25519PublicKey] is filled from announces; seal fails until it is set.
 */
data class ConversationEntity(
    val id: Long = 0,
    val peerMeshId: ByteArray,
    val displayName: String,
    val lastMessageTime: Long,
    val profileOverride: RoutingProfile? = null,
    val peerX25519PublicKey: ByteArray? = null,
    val identityX25519: ByteArray? = null,
    val routingMeshId: ByteArray? = null,
    val signPublicKey: ByteArray? = null,
)
