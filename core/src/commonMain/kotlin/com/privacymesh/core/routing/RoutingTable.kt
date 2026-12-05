package com.privacymesh.core.routing

/**
 * User-defined static routing preference. When a destination meshId is in this
 * table, PathSelector uses the specified hop constraints instead of the profile
 * defaults (global excluded/forced bearers are overridden for that destination).
 *
 * [destinationMeshId] is a 16-byte identifier. Stored as hex in prefs.
 * [hopConstraints] must have exactly [hopCount] entries (default 3).
 * [hopCount] is validated on construction: must be in 1..[MAX_HOPS].
 *
 * Security invariant: hopCount=1 is allowed ONLY if that one hop is MIX_CAPABLE
 * (not a direct path). PathSelector enforces this. hopCount cannot be 0.
 */
data class RoutingTable(
    val destinationMeshId: ByteArray,
    val hopConstraints: List<HopConstraint>,
    val hopCount: Int = hopConstraints.size,
) {
    init {
        require(destinationMeshId.size == MESH_ID_LEN) { "meshId must be $MESH_ID_LEN bytes" }
        require(hopCount in 1..MAX_HOPS) { "hopCount $hopCount out of range 1..$MAX_HOPS" }
        require(hopConstraints.size == hopCount) { "hopConstraints size must equal hopCount" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RoutingTable) return false
        return destinationMeshId.contentEquals(other.destinationMeshId) &&
            hopConstraints == other.hopConstraints &&
            hopCount == other.hopCount
    }

    override fun hashCode(): Int {
        var result = destinationMeshId.contentHashCode()
        result = 31 * result + hopConstraints.hashCode()
        result = 31 * result + hopCount
        return result
    }

    companion object {
        const val MESH_ID_LEN = 16
        const val MAX_HOPS = 5
        const val HEX_LEN = MESH_ID_LEN * 2

        /**
         * Encode a 16-byte mesh id as 32 lowercase hex characters.
         * Preconditions: [id] size is [MESH_ID_LEN].
         */
        fun meshIdToHex(id: ByteArray): String {
            require(id.size == MESH_ID_LEN) { "meshId must be $MESH_ID_LEN bytes" }
            return id.joinToString("") { b -> "%02x".format(b) }
        }

        /**
         * Decode 32 hex characters to 16 bytes. Returns null if length or alphabet is wrong.
         * Does not treat a successful lookup of a peer as validation of a malformed token.
         */
        fun meshIdFromHex(hex: String): ByteArray? {
            val trimmed = hex.trim()
            if (trimmed.length != HEX_LEN) return null
            if (trimmed.any { ch -> ch !in HEX_ALPHABET }) return null
            return ByteArray(MESH_ID_LEN) { i ->
                val hi = trimmed[i * 2].digitToInt(HEX_RADIX)
                val lo = trimmed[i * 2 + 1].digitToInt(HEX_RADIX)
                ((hi shl NIBBLE_BITS) or lo).toByte()
            }
        }

        private const val HEX_RADIX = 16
        private const val NIBBLE_BITS = 4
        private const val HEX_ALPHABET = "0123456789abcdefABCDEF"
    }
}
