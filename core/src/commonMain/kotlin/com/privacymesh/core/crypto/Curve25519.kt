package com.privacymesh.core.crypto

import java.math.BigInteger
import java.security.SecureRandom

/**
 * X25519 (RFC 7748) plus low-order / identity rejection on the u-coordinate.
 *
 * NOT CONSTANT-TIME. BigInteger arithmetic and a boolean-branch [cswap] leak
 * the mix scalar via timing. Do not use this on a production Sphinx peel path.
 * Production MUST use [NaclBridge.curve25519DH] / libsodium `crypto_scalarmult`.
 * This object is a JVM/desktop test fallback only.
 */
internal object Curve25519 {
    private val P: BigInteger = BigInteger.valueOf(2).pow(255).subtract(BigInteger.valueOf(19))
    private val A24 = BigInteger.valueOf(121665)
    private val BASE_U = BigInteger.valueOf(9)

    // libsodium's small-order u-coordinates in little-endian (RFC 7748) byte order.
    // Stored directly as LE bytes; no hex-reversal needed. The sharedSecret() all-zero
    // check is a defence-in-depth backstop for any point we miss here.
    private val LOW_ORDER: List<ByteArray> = listOf(
        // 0: identity u=0
        ByteArray(32),
        // 1: u=1 (order 8 point)
        ByteArray(32).also { it[0] = 1 },
        // 2: order-8 point u=325606250916557431795983626356110631294008115727848805560023387167927233504 (LE)
        byteArrayOf(
            0xe0.toByte(), 0xeb.toByte(), 0x7a, 0x7c, 0x3b, 0x41, 0xb8.toByte(), 0xae.toByte(),
            0x16, 0x56, 0xe3.toByte(), 0xfa.toByte(), 0xf1.toByte(), 0x9f.toByte(), 0xc4.toByte(), 0x6a,
            0xda.toByte(), 0x09, 0x8d.toByte(), 0xeb.toByte(), 0x9c.toByte(), 0x32, 0xb1.toByte(), 0xfd.toByte(),
            0x86.toByte(), 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8.toByte(), 0x00,
        ),
        // 3: order-8 point u=39382357235489614581723060781553021112529911719440698176882885853963445705313 (LE)
        byteArrayOf(
            0x5f, 0x9c.toByte(), 0x95.toByte(), 0xbc.toByte(), 0xa3.toByte(), 0x50, 0x8c.toByte(), 0x24,
            0xb1.toByte(), 0xd0.toByte(), 0xb1.toByte(), 0x55, 0x9c.toByte(), 0x83.toByte(), 0xef.toByte(), 0x5b,
            0x04, 0x44, 0x5c, 0xc4.toByte(), 0x58, 0x1c, 0x8e.toByte(), 0x86.toByte(),
            0xd8.toByte(), 0x22, 0x4e, 0xdd.toByte(), 0xd0.toByte(), 0x9f.toByte(), 0x11, 0x57,
        ),
        // 4: p-1 LE: 0xec ff...ff 7f
        ByteArray(32).also { it.fill(0xff.toByte()); it[0] = 0xec.toByte(); it[31] = 0x7f },
        // 5: p LE: 0xed ff...ff 7f
        ByteArray(32).also { it.fill(0xff.toByte()); it[0] = 0xed.toByte(); it[31] = 0x7f },
        // 6: p+1 LE: 0xee ff...ff 7f
        ByteArray(32).also { it.fill(0xff.toByte()); it[0] = 0xee.toByte(); it[31] = 0x7f },
    )

    /** RFC 7748 clamped 32-byte X25519 private scalar. */
    fun generatePrivate(rng: SecureRandom = SecureRandom()): ByteArray {
        val s = ByteArray(32)
        rng.nextBytes(s)
        clamp(s)
        return s
    }

    /** X25519 public u-coordinate for [priv] (clamped copy; input is not mutated). */
    fun publicFromPrivate(priv: ByteArray): ByteArray {
        val clamped = priv.copyOf()
        try {
            clamp(clamped)
            return encodeU(mul(decodeScalar(clamped), BASE_U))
        } finally {
            clamped.fill(0)
        }
    }

    /**
     * Like [sharedSecret] but takes a pre-accumulated scalar (output of [scalarProduct])
     * and does NOT apply RFC 7748 clamping — the scalar is used as-is (decoded from LE).
     *
     * Used by Sphinx [SphinxLayer] to compute shared secrets for hops beyond the first,
     * where the scalar is a product of the ephemeral key and blinding factors (mod l),
     * and re-clamping would corrupt the mathematical relationship.
     */
    fun sharedSecretAccumulated(accumulatedScalar: ByteArray, peerPublic: ByteArray): ByteArray? {
        if (peerPublic.size != 32 || accumulatedScalar.size != 32) return null
        if (isLowOrder(peerPublic)) return null
        val ss = encodeU(mul(decodeScalar(accumulatedScalar), decodeU(peerPublic)))
        if (ss.all { it == 0.toByte() }) return null
        return ss
    }

    /**
     * X25519 shared secret with RFC 7748 clamping on [priv].
     * Returns null if [peerPublic] is the wrong length, low-order, or the
     * product is the identity (all-zero).
     */
    fun sharedSecret(priv: ByteArray, peerPublic: ByteArray): ByteArray? {
        if (peerPublic.size != 32) return null
        if (isLowOrder(peerPublic)) return null
        val clamped = priv.copyOf()
        try {
            clamp(clamped)
            val ss = encodeU(mul(decodeScalar(clamped), decodeU(peerPublic)))
            if (ss.all { it == 0.toByte() }) return null
            return ss
        } finally {
            clamped.fill(0)
        }
    }

    /** True if [u] is a known low-order Curve25519 u-coordinate (or not 32 bytes). */
    fun isLowOrder(u: ByteArray): Boolean {
        if (u.size != 32) return true
        val copy = u.copyOf()
        copy[31] = (copy[31].toInt() and 0x7F).toByte()
        for (bad in LOW_ORDER) {
            var diff = 0
            for (i in 0 until 32) {
                diff = diff or (copy[i].toInt() xor bad[i].toInt())
            }
            if (diff == 0) return true
        }
        return false
    }

    /**
     * Multiplies two Curve25519 scalars modulo the group order l.
     *
     * Used by Sphinx [wrap] to accumulate the blinding chain so that the
     * DH scalar at hop i equals ephemeral * b0 * b1 * ... * b(i-1) (mod l).
     *
     * Inputs are decoded as 32-byte little-endian unsigned integers.
     * Result is NOT clamped; [sharedSecret] and [blind] clamp internally.
     */
    fun scalarProduct(a: ByteArray, b: ByteArray): ByteArray {
        require(a.size == 32 && b.size == 32) { "scalarProduct requires 32-byte scalars" }
        val ai = leToInt(a)
        // Clamp b before multiplying, matching what blind() and sharedSecret() do with the blind scalar.
        val bc = b.copyOf(); clamp(bc)
        val bi = leToInt(bc); bc.fill(0)
        return intToLe(ai.multiply(bi).mod(GROUP_ORDER))
    }

    /**
     * Birational Ed25519 public key → X25519 u-coordinate
     * (libsodium `crypto_sign_ed25519_pk_to_curve25519` / RFC 7748).
     * Returns null if [edPk] is not 32 bytes, y=1 (division by zero), or the
     * resulting u-coordinate is low-order.
     */
    fun ed25519PublicToX25519(edPk: ByteArray): ByteArray? {
        if (edPk.size != 32) return null
        val yBytes = edPk.copyOf()
        try {
            yBytes[31] = (yBytes[31].toInt() and 0x7F).toByte()
            val y = leToInt(yBytes).mod(P)
            val denom = BigInteger.ONE.subtract(y).mod(P)
            if (denom == BigInteger.ZERO) return null
            val u = BigInteger.ONE.add(y).multiply(denom.modInverse(P)).mod(P)
            val out = encodeU(u)
            if (isLowOrder(out)) return null
            return out
        } finally {
            yBytes.fill(0)
        }
    }

    /** Blind alpha: encode(u * blind_scalar). */
    fun blind(alpha: ByteArray, blind32: ByteArray): ByteArray {
        val b = blind32.copyOf()
        try {
            clamp(b)
            return encodeU(mul(decodeScalar(b), decodeU(alpha)))
        } finally {
            b.fill(0)
        }
    }

    private fun clamp(s: ByteArray) {
        s[0] = (s[0].toInt() and 248).toByte()
        s[31] = (s[31].toInt() and 127).toByte()
        s[31] = (s[31].toInt() or 64).toByte()
    }

    private fun decodeScalar(s: ByteArray): BigInteger = leToInt(s)

    private fun decodeU(u: ByteArray): BigInteger {
        val t = u.copyOf()
        t[31] = (t[31].toInt() and 0x7F).toByte()
        return leToInt(t).mod(P)
    }

    private fun encodeU(u: BigInteger): ByteArray {
        val v = u.mod(P)
        val out = ByteArray(32)
        val bytes = v.toByteArray()
        val src = if (bytes.size > 32) bytes.copyOfRange(bytes.size - 32, bytes.size) else bytes
        for (i in src.indices) {
            out[i] = src[src.size - 1 - i]
        }
        return out
    }

    private fun leToInt(b: ByteArray): BigInteger {
        val rev = ByteArray(b.size + 1)
        for (i in b.indices) rev[b.size - i] = b[i]
        return BigInteger(rev)
    }

    /**
     * Encodes a BigInteger as a 32-byte little-endian unsigned integer.
     * Inverse of [leToInt].
     */
    private fun intToLe(v: BigInteger): ByteArray {
        val out = ByteArray(32)
        // BigInteger.toByteArray() is big-endian, two's-complement (may have leading 0x00)
        val be = v.toByteArray()
        // Strip optional leading sign byte
        val stripped = if (be.size > 32 && be[0] == 0.toByte()) be.copyOfRange(1, be.size) else be
        // Reverse into little-endian output, left-pad with zeros if shorter than 32 bytes
        for (i in stripped.indices) {
            if (i < 32) out[stripped.size - 1 - i] = stripped[i]
        }
        return out
    }

    private val GROUP_ORDER = BigInteger("7237005577332262213973186563042994240857116359379907606001950938285454250989")

    private fun mul(k: BigInteger, u: BigInteger): BigInteger {
        val x1 = u
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = u
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val kt = if (k.testBit(t)) 1 else 0
            swap = swap xor kt
            cswap(swap, x2, x3).let { x2 = it.first; x3 = it.second }
            cswap(swap, z2, z3).let { z2 = it.first; z3 = it.second }
            swap = kt
            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            x3 = da.add(cb).mod(P).let { it.multiply(it).mod(P) }
            z3 = x1.multiply(da.subtract(cb).mod(P).let { it.multiply(it).mod(P) }).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e).mod(P)).mod(P)).mod(P)
        }
        cswap(swap, x2, x3).let { x2 = it.first; x3 = it.second }
        cswap(swap, z2, z3).let { z2 = it.first; z3 = it.second }
        return x2.multiply(z2.modInverse(P)).mod(P)
    }

    private fun cswap(swap: Int, a: BigInteger, b: BigInteger): Pair<BigInteger, BigInteger> {
        if (swap == 0) return a to b
        return b to a
    }

}
