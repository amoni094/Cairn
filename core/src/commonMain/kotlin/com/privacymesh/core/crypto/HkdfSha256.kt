package com.privacymesh.core.crypto

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * HKDF-SHA256 (RFC 5869). Domain-separated by [info] labels; salt may be empty.
 */
internal object HkdfSha256 {
    private const val HASH_LEN = 32

    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val s = if (salt.isEmpty()) ByteArray(HASH_LEN) else salt
        mac.init(SecretKeySpec(s, "HmacSHA256"))
        return mac.doFinal(ikm)
    }

    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length > 0 && length <= 255 * HASH_LEN)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        val out = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        try {
            while (offset < length) {
                val prev = t
                mac.reset()
                mac.update(prev)
                mac.update(info)
                mac.update(counter.toByte())
                t = mac.doFinal()
                if (prev.isNotEmpty()) prev.fill(0)
                val n = minOf(HASH_LEN, length - offset)
                System.arraycopy(t, 0, out, offset, n)
                offset += n
                counter += 1
            }
            return out
        } finally {
            t.fill(0)
        }
    }

    fun derive(ikm: ByteArray, info: String, length: Int = 32, salt: ByteArray = ByteArray(0)): ByteArray {
        val prk = extract(salt, ikm)
        return try {
            expand(prk, info.toByteArray(Charsets.US_ASCII), length)
        } finally {
            prk.fill(0)
        }
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }
}
