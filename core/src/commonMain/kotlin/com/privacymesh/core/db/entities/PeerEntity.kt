package com.privacymesh.core.db.entities

/**
 * Cached announce. [meshId] is unique. Compellability is a legal-cost heuristic.
 */
data class PeerEntity(
    val id: Long = 0,
    val meshId: ByteArray,
    val displayName: String,
    val isMixCapable: Boolean,
    val isInternetCapable: Boolean,
    val compellabilityScore: Double,
    val lastSeen: Long,
)
