package com.privacymesh.core.crypto

import kotlin.test.Test
import kotlin.test.assertContentEquals

class ChaCha20RoundTrip {
    @Test
    fun `chacha20 xor twice restores plaintext`() {
        val key = ByteArray(32) { it.toByte() }
        val nonce = ByteArray(12) { (it + 1).toByte() }
        val plaintext = "privacy-mesh chacha round trip".encodeToByteArray()

        val cipher = ChaCha20.xor(key, nonce, plaintext)
        val roundTrip = ChaCha20.xor(key, nonce, cipher)

        assertContentEquals(plaintext, roundTrip)
    }
}
