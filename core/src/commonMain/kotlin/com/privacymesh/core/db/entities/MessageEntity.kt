package com.privacymesh.core.db.entities

import com.privacymesh.core.routing.RoutingProfile

/**
 * Stored message row. [content] is sealed ciphertext, never plaintext.
 * Do not log [senderMeshId] or [content].
 */
data class MessageEntity(
    val id: Long = 0,
    val conversationId: Long,
    val content: ByteArray,
    val senderMeshId: ByteArray,
    val timestamp: Long,
    val status: String,
    val routingProfile: RoutingProfile,
)
