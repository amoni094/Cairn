package com.privacymesh.core.crypto

/**
 * ChaCha20 (RFC 7539) keystream. Used as a length-preserving SPRP XOR, not AEAD.
 */
internal object ChaCha20 {
    fun xor(key: ByteArray, nonce12: ByteArray, data: ByteArray, counter: Int = 1): ByteArray {
        require(key.size == 32) { "ChaCha20 key must be 32 bytes" }
        require(nonce12.size == 12) { "ChaCha20 nonce must be 12 bytes" }
        val out = data.copyOf()
        val block = IntArray(16)
        val ks = ByteArray(64)
        var offset = 0
        var ctr = counter
        try {
            while (offset < out.size) {
                if (offset > 0 && ctr == 0) {
                    error("ChaCha20 counter wrapped")
                }
                chachaBlock(block, key, nonce12, ctr)
                intsToBytes(block, ks)
                val n = minOf(64, out.size - offset)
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
        val s0 = 0x61707865
        val s1 = 0x3320646e
        val s2 = 0x79622d32
        val s3 = 0x6b206574
        val k0 = leInt(key, 0)
        val k1 = leInt(key, 4)
        val k2 = leInt(key, 8)
        val k3 = leInt(key, 12)
        val k4 = leInt(key, 16)
        val k5 = leInt(key, 20)
        val k6 = leInt(key, 24)
        val k7 = leInt(key, 28)
        val n0 = leInt(nonce, 0)
        val n1 = leInt(nonce, 4)
        val n2 = leInt(nonce, 8)
        var x0 = s0; var x1 = s1; var x2 = s2; var x3 = s3
        var x4 = k0; var x5 = k1; var x6 = k2; var x7 = k3
        var x8 = k4; var x9 = k5; var x10 = k6; var x11 = k7
        var x12 = counter; var x13 = n0; var x14 = n1; var x15 = n2
        repeat(10) {
            x0 += x4; x12 = rotl(x12 xor x0, 16)
            x8 += x12; x4 = rotl(x4 xor x8, 12)
            x0 += x4; x12 = rotl(x12 xor x0, 8)
            x8 += x12; x4 = rotl(x4 xor x8, 7)

            x1 += x5; x13 = rotl(x13 xor x1, 16)
            x9 += x13; x5 = rotl(x5 xor x9, 12)
            x1 += x5; x13 = rotl(x13 xor x1, 8)
            x9 += x13; x5 = rotl(x5 xor x9, 7)

            x2 += x6; x14 = rotl(x14 xor x2, 16)
            x10 += x14; x6 = rotl(x6 xor x10, 12)
            x2 += x6; x14 = rotl(x14 xor x2, 8)
            x10 += x14; x6 = rotl(x6 xor x10, 7)

            x3 += x7; x15 = rotl(x15 xor x3, 16)
            x11 += x15; x7 = rotl(x7 xor x11, 12)
            x3 += x7; x15 = rotl(x15 xor x3, 8)
            x11 += x15; x7 = rotl(x7 xor x11, 7)

            x0 += x5; x15 = rotl(x15 xor x0, 16)
            x10 += x15; x5 = rotl(x5 xor x10, 12)
            x0 += x5; x15 = rotl(x15 xor x0, 8)
            x10 += x15; x5 = rotl(x5 xor x10, 7)

            x1 += x6; x12 = rotl(x12 xor x1, 16)
            x11 += x12; x6 = rotl(x6 xor x11, 12)
            x1 += x6; x12 = rotl(x12 xor x1, 8)
            x11 += x12; x6 = rotl(x6 xor x11, 7)

            x2 += x7; x13 = rotl(x13 xor x2, 16)
            x8 += x13; x7 = rotl(x7 xor x8, 12)
            x2 += x7; x13 = rotl(x13 xor x2, 8)
            x8 += x13; x7 = rotl(x7 xor x8, 7)

            x3 += x4; x14 = rotl(x14 xor x3, 16)
            x9 += x14; x4 = rotl(x4 xor x9, 12)
            x3 += x4; x14 = rotl(x14 xor x3, 8)
            x9 += x14; x4 = rotl(x4 xor x9, 7)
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
        var i = 0
        var o = 0
        while (i < 16) {
            val v = ints[i]
            out[o] = v.toByte()
            out[o + 1] = (v ushr 8).toByte()
            out[o + 2] = (v ushr 16).toByte()
            out[o + 3] = (v ushr 24).toByte()
            i += 1
            o += 4
        }
    }
}
