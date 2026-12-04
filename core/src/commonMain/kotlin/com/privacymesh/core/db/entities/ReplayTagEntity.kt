package com.privacymesh.core.db.entities

/**
 * Persistent Sphinx replay tag. Wiped only on identity rotation.
 */
data class ReplayTagEntity(
    val id: Long = 0,
    val tagHash: ByteArray,
    val epoch: Long,
    val insertedAt: Long,
)
