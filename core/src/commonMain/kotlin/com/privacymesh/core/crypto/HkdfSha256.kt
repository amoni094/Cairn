package com.privacymesh.core.crypto

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * HKDF-SHA256 (RFC 5869). Domain-separated by [info] labels; salt may be empty.
 */
internal object HkdfSha256 {
    private const val HASH_LEN = 32
    private const val HMAC_ALG = "HmacSHA256"

    /** HKDF-Extract: PRK = HMAC-Hash(salt, IKM). Empty [salt] becomes HASH_LEN zeros. */
    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALG)
        val s = if (salt.isEmpty()) ByteArray(HASH_LEN) else salt
        mac.init(SecretKeySpec(s, HMAC_ALG))
        return mac.doFinal(ikm)
    }

    /** HKDF-Expand: OKM of [length] bytes from [prk] and [info]. */
    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length > 0 && length <= 255 * HASH_LEN)
        val mac = Mac.getInstance(HMAC_ALG)
        mac.init(SecretKeySpec(prk, HMAC_ALG))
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
                t.copyInto(out, destinationOffset = offset, startIndex = 0, endIndex = n)
                offset += n
                counter += 1
            }
            return out
        } finally {
            t.fill(0)
        }
    }

    /** Extract-then-expand with raw [info] bytes. Default output is 32 bytes. */
    fun derive(ikm: ByteArray, info: ByteArray, length: Int = 32, salt: ByteArray = ByteArray(0)): ByteArray {
        val prk = extract(salt, ikm)
        return try {
            expand(prk, info, length)
        } finally {
            prk.fill(0)
        }
    }

    /** Extract-then-expand with a US-ASCII [info] label. Default output is 32 bytes. */
    fun derive(ikm: ByteArray, info: String, length: Int = 32, salt: ByteArray = ByteArray(0)): ByteArray {
        val prk = extract(salt, ikm)
        return try {
            expand(prk, info.toByteArray(Charsets.US_ASCII), length)
        } finally {
            prk.fill(0)
        }
    }

    /** HMAC-SHA256(key, data). */
    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALG)
        mac.init(SecretKeySpec(key, HMAC_ALG))
        return mac.doFinal(data)
    }
}
