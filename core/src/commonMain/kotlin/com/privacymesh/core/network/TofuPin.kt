package com.privacymesh.core.network

data class TofuPin(
    val signPk: ByteArray,
    val identityX25519: ByteArray,
    val displayName: String,
    val pinnedAtMs: Long,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is TofuPin) return false
        return signPk.contentEquals(other.signPk) &&
            identityX25519.contentEquals(other.identityX25519) &&
            displayName == other.displayName &&
            pinnedAtMs == other.pinnedAtMs
    }
    override fun hashCode(): Int {
        var r = signPk.contentHashCode()
        r = 31 * r + identityX25519.contentHashCode()
        r = 31 * r + displayName.hashCode()
        r = 31 * r + pinnedAtMs.hashCode()
        return r
    }
}
