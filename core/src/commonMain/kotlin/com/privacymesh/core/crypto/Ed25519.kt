package com.privacymesh.core.crypto

import java.math.BigInteger
import java.security.MessageDigest

internal object Ed25519 {
    private val ZERO = BigInteger.ZERO
    private val ONE = BigInteger.ONE
    private val TWO = BigInteger.valueOf(2)
    private val EIGHT = BigInteger.valueOf(8)
    val P: BigInteger = TWO.pow(255).subtract(BigInteger.valueOf(19))
    val L: BigInteger = BigInteger("7237005577332262213973186563042994240857116359379907606001950938285454250989")
    private val D: BigInteger =
        BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P)
    private val I: BigInteger = TWO.modPow(P.subtract(ONE).divide(BigInteger.valueOf(4)), P)
    private val BY: BigInteger =
        BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P)
    private val BX: BigInteger = recoverX(BY, 0)!!
    private val BASE = Pt(BX, BY)

    data class Pt(val x: BigInteger, val y: BigInteger) {
        companion object {
            val IDENTITY = Pt(ZERO, ONE)
        }
    }

    fun sha512(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)
    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun clampEd25519Scalar(s: ByteArray): ByteArray {
        require(s.size == 32)
        val out = s.copyOf()
        out[0] = (out[0].toInt() and 248).toByte()
        out[31] = (out[31].toInt() and 127).toByte()
        out[31] = (out[31].toInt() or 64).toByte()
        return out
    }

    fun scalarReduce(in64: ByteArray): ByteArray {
        require(in64.size == 64)
        return intToLe32(leToInt(in64).mod(L))
    }

    fun scalarAdd(x: ByteArray, y: ByteArray): ByteArray {
        require(x.size == 32 && y.size == 32)
        return intToLe32(leToInt(x).add(leToInt(y)).mod(L))
    }

    fun scalarmultBaseNoclamp(scalar: ByteArray): ByteArray {
        require(scalar.size == 32)
        return encode(scalarmult(BASE, leToInt(scalar).mod(L)))
    }

    fun pointAdd(pEnc: ByteArray, qEnc: ByteArray): ByteArray? {
        val p = decode(pEnc) ?: return null
        val q = decode(qEnc) ?: return null
        return encode(add(p, q))
    }

    fun isValidPoint(pEnc: ByteArray): Boolean {
        if (pEnc.size != 32) return false
        val p = decode(pEnc) ?: return false
        if (!encode(p).contentEquals(pEnc)) return false
        if (scalarmult(p, EIGHT) == Pt.IDENTITY) return false
        if (scalarmult(p, L) != Pt.IDENTITY) return false
        return true
    }

    fun sign(scalar: ByteArray, publicKey: ByteArray, nonceSeed: ByteArray, message: ByteArray): ByteArray {
        require(scalar.size == 32 && publicKey.size == 32 && nonceSeed.size == 32)
        val r = scalarReduce(sha512(nonceSeed + message))
        val R = scalarmultBaseNoclamp(r)
        val k = scalarReduce(sha512(R + publicKey + message))
        val s = leToInt(r).add(leToInt(k).multiply(leToInt(scalar))).mod(L)
        return R + intToLe32(s)
    }

    fun verify(publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        val R = signature.copyOfRange(0, 32)
        val S = signature.copyOfRange(32, 64)
        val sInt = leToInt(S)
        if (sInt >= L) return false
        val A = decode(publicKey) ?: return false
        val k = leToInt(sha512(R + publicKey + message)).mod(L)
        val left = scalarmult(BASE, sInt)
        val rPt = decode(R) ?: return false
        val right = add(rPt, scalarmult(A, k))
        return left.x == right.x && left.y == right.y
    }

    fun identityPoint(): ByteArray {
        val out = ByteArray(32)
        out[0] = 1
        return out
    }

    private fun add(p: Pt, q: Pt): Pt {
        if (p == Pt.IDENTITY) return q
        if (q == Pt.IDENTITY) return p
        val x1x2 = p.x.multiply(q.x).mod(P)
        val y1y2 = p.y.multiply(q.y).mod(P)
        val x1y2 = p.x.multiply(q.y).mod(P)
        val y1x2 = p.y.multiply(q.x).mod(P)
        val dxxyy = D.multiply(x1x2).mod(P).multiply(y1y2).mod(P)
        val invX = ONE.add(dxxyy).modInverse(P)
        val invY = ONE.subtract(dxxyy).mod(P).modInverse(P)
        val x3 = x1y2.add(y1x2).mod(P).multiply(invX).mod(P)
        val y3 = y1y2.add(x1x2).mod(P).multiply(invY).mod(P)
        return Pt(x3, y3)
    }

    private fun scalarmult(p: Pt, k: BigInteger): Pt {
        var q = Pt.IDENTITY
        var n = k
        var addend = p
        while (n.signum() > 0) {
            if (n.testBit(0)) q = add(q, addend)
            addend = add(addend, addend)
            n = n.shiftRight(1)
        }
        return q
    }

    private fun recoverX(y: BigInteger, sign: Int): BigInteger? {
        val yy = y.multiply(y).mod(P)
        val u = yy.subtract(ONE).mod(P)
        val v = D.multiply(yy).add(ONE).mod(P)
        val x2 = u.multiply(v.modInverse(P)).mod(P)
        var x = x2.modPow(P.add(BigInteger.valueOf(3)).divide(EIGHT), P)
        if (x.multiply(x).subtract(x2).mod(P).signum() != 0) {
            x = x.multiply(I).mod(P)
        }
        if (x.multiply(x).subtract(x2).mod(P).signum() != 0) return null
        if (x.testBit(0) != (sign == 1)) {
            x = P.subtract(x)
        }
        return x
    }

    private fun decode(enc: ByteArray): Pt? {
        if (enc.size != 32) return null
        val yBytes = enc.copyOf()
        val sign = (yBytes[31].toInt() ushr 7) and 1
        yBytes[31] = (yBytes[31].toInt() and 0x7f).toByte()
        val y = leToInt(yBytes)
        if (y >= P) return null
        val x = recoverX(y, sign) ?: return null
        return Pt(x, y)
    }

    private fun encode(p: Pt): ByteArray {
        val out = intToLe32(p.y)
        if (p.x.testBit(0)) {
            out[31] = (out[31].toInt() or 0x80).toByte()
        }
        return out
    }

    private fun leToInt(b: ByteArray): BigInteger {
        val rev = ByteArray(b.size)
        for (i in b.indices) rev[b.size - 1 - i] = b[i]
        return BigInteger(1, rev)
    }

    private fun intToLe32(n: BigInteger): ByteArray {
        val out = ByteArray(32)
        val be = n.toByteArray()
        var srcOff = 0
        var srcLen = be.size
        if (srcLen > 0 && be[0] == 0.toByte()) {
            srcOff = 1
            srcLen -= 1
        }
        val copy = minOf(32, srcLen)
        for (i in 0 until copy) {
            out[i] = be[srcOff + srcLen - 1 - i]
        }
        return out
    }
}
