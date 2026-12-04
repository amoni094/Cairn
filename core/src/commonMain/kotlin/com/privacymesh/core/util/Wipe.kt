package com.privacymesh.core.util

/**
 * Overwrite every byte with zero. Call immediately after a key, seed, or
 * shared secret is no longer needed so it does not linger in the heap.
 */
fun ByteArray.wipe() {
    fill(0)
}
