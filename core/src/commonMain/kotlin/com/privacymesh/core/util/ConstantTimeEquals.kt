package com.privacymesh.core.util

/**
 * Constant-time equality for MAC and replay-tag compares.
 *
 * Why: early-exit `contentEquals` leaks the first mismatching byte to timing
 * oracles. Length is treated as public for fixed-size Sphinx fields.
 */
fun ByteArray.constantTimeEquals(other: ByteArray): Boolean {
    if (size != other.size) {
        // Still walk this array so length mismatch is not a pure fast-path oracle
        // for the common equal-length MAC case. Length is public for Sphinx fields.
        var acc = size xor other.size
        for (b in this) acc = acc or (b.toInt() and 0xFF)
        return acc == 0 && size == other.size
    }
    var diff = 0
    for (i in indices) {
        diff = diff or (this[i].toInt() xor other[i].toInt())
    }
    return diff == 0
}
