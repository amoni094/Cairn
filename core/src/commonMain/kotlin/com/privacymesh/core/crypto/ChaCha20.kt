package com.privacymesh.core.crypto

/**
 * ChaCha20 (RFC 7539) keystream. Used as a length-preserving SPRP XOR, not AEAD.
 */
internal object ChaCha20 {
    const val KEY_LEN = 32
    const val NONCE_LEN = 12
    const val BLOCK_LEN = 64
    const val DEFAULT_COUNTER = 1
    private const val STATE_WORDS = 16
    private const val WORD_BYTES = 4
    private const val DOUBLE_ROUNDS = 10
    /** RFC 7539 "expand 32-byte k" little-endian words. */
    private const val SIGMA_0 = 0x61707865
    private const val SIGMA_1 = 0x3320646e
    private const val SIGMA_2 = 0x79622d32
    private const val SIGMA_3 = 0x6b206574
    private const val ROT_16 = 16
    private const val ROT_12 = 12
    private const val ROT_8 = 8
    private const val ROT_7 = 7

    /**
     * XOR [data] with the ChaCha20 keystream for [key] and 12-byte [nonce12].
     * The block counter defaults to 1 (RFC 7539 §2.8).
     */
    fun xor(key: ByteArray, nonce12: ByteArray, data: ByteArray, counter: Int = DEFAULT_COUNTER): ByteArray {
        require(key.size == KEY_LEN) { "ChaCha20 key must be 32 bytes" }
        require(nonce12.size == NONCE_LEN) { "ChaCha20 nonce must be 12 bytes" }
        val out = data.copyOf()
        val block = IntArray(STATE_WORDS)
        val ks = ByteArray(BLOCK_LEN)
        var offset = 0
        var ctr = counter
        try {
            while (offset < out.size) {
                if (offset > 0 && ctr == 0) {
                    error("ChaCha20 counter wrapped")
                }
                chachaBlock(block, key, nonce12, ctr)
                intsToBytes(block, ks)
                val n = minOf(BLOCK_LEN, out.size - offset)
                for (i in 0 until n) {
                    out[offset + i] = (out[offset + i].toInt() xor (ks[i].toInt() and 0xFF)).toByte()
                }
                offset += n
                ctr += 1
            }
            return out
        } finally {
            ks.fill(0)
            block.fill(0)
        }
    }

    private fun chachaBlock(out: IntArray, key: ByteArray, nonce: ByteArray, counter: Int) {
        val s0 = SIGMA_0
        val s1 = SIGMA_1
        val s2 = SIGMA_2
        val s3 = SIGMA_3
        val k0 = leInt(key, 0 * WORD_BYTES)
        val k1 = leInt(key, 1 * WORD_BYTES)
        val k2 = leInt(key, 2 * WORD_BYTES)
        val k3 = leInt(key, 3 * WORD_BYTES)
        val k4 = leInt(key, 4 * WORD_BYTES)
        val k5 = leInt(key, 5 * WORD_BYTES)
        val k6 = leInt(key, 6 * WORD_BYTES)
        val k7 = leInt(key, 7 * WORD_BYTES)
        val n0 = leInt(nonce, 0 * WORD_BYTES)
        val n1 = leInt(nonce, 1 * WORD_BYTES)
        val n2 = leInt(nonce, 2 * WORD_BYTES)
        var x0 = s0; var x1 = s1; var x2 = s2; var x3 = s3
        var x4 = k0; var x5 = k1; var x6 = k2; var x7 = k3
        var x8 = k4; var x9 = k5; var x10 = k6; var x11 = k7
        var x12 = counter; var x13 = n0; var x14 = n1; var x15 = n2
        repeat(DOUBLE_ROUNDS) {
            x0 += x4; x12 = rotl(x12 xor x0, ROT_16)
            x8 += x12; x4 = rotl(x4 xor x8, ROT_12)
            x0 += x4; x12 = rotl(x12 xor x0, ROT_8)
            x8 += x12; x4 = rotl(x4 xor x8, ROT_7)

            x1 += x5; x13 = rotl(x13 xor x1, ROT_16)
            x9 += x13; x5 = rotl(x5 xor x9, ROT_12)
            x1 += x5; x13 = rotl(x13 xor x1, ROT_8)
            x9 += x13; x5 = rotl(x5 xor x9, ROT_7)

            x2 += x6; x14 = rotl(x14 xor x2, ROT_16)
            x10 += x14; x6 = rotl(x6 xor x10, ROT_12)
            x2 += x6; x14 = rotl(x14 xor x2, ROT_8)
            x10 += x14; x6 = rotl(x6 xor x10, ROT_7)

            x3 += x7; x15 = rotl(x15 xor x3, ROT_16)
            x11 += x15; x7 = rotl(x7 xor x11, ROT_12)
            x3 += x7; x15 = rotl(x15 xor x3, ROT_8)
            x11 += x15; x7 = rotl(x7 xor x11, ROT_7)

            x0 += x5; x15 = rotl(x15 xor x0, ROT_16)
            x10 += x15; x5 = rotl(x5 xor x10, ROT_12)
            x0 += x5; x15 = rotl(x15 xor x0, ROT_8)
            x10 += x15; x5 = rotl(x5 xor x10, ROT_7)

            x1 += x6; x12 = rotl(x12 xor x1, ROT_16)
            x11 += x12; x6 = rotl(x6 xor x11, ROT_12)
            x1 += x6; x12 = rotl(x12 xor x1, ROT_8)
            x11 += x12; x6 = rotl(x6 xor x11, ROT_7)

            x2 += x7; x13 = rotl(x13 xor x2, ROT_16)
            x8 += x13; x7 = rotl(x7 xor x8, ROT_12)
            x2 += x7; x13 = rotl(x13 xor x2, ROT_8)
            x8 += x13; x7 = rotl(x7 xor x8, ROT_7)

            x3 += x4; x14 = rotl(x14 xor x3, ROT_16)
            x9 += x14; x4 = rotl(x4 xor x9, ROT_12)
            x3 += x4; x14 = rotl(x14 xor x3, ROT_8)
            x9 += x14; x4 = rotl(x4 xor x9, ROT_7)
        }
        out[0] = x0 + s0; out[1] = x1 + s1; out[2] = x2 + s2; out[3] = x3 + s3
        out[4] = x4 + k0; out[5] = x5 + k1; out[6] = x6 + k2; out[7] = x7 + k3
        out[8] = x8 + k4; out[9] = x9 + k5; out[10] = x10 + k6; out[11] = x11 + k7
        out[12] = x12 + counter; out[13] = x13 + n0; out[14] = x14 + n1; out[15] = x15 + n2
    }

    private fun rotl(v: Int, n: Int): Int = (v shl n) or (v ushr (32 - n))

    private fun leInt(b: ByteArray, off: Int): Int {
        return (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)
    }

    private fun intsToBytes(ints: IntArray, out: ByteArray) {
        for (i in 0 until STATE_WORDS) {
            val v = ints[i]
            val o = i * WORD_BYTES
            out[o] = v.toByte()
            out[o + 1] = (v ushr 8).toByte()
            out[o + 2] = (v ushr 16).toByte()
            out[o + 3] = (v ushr 24).toByte()
        }
    }
}
