import CryptoKit
import Foundation
import Security

/// X25519 (RFC 7748), Ed25519↔X25519 birational map, RFC clamp, and the
/// libsodium 7-point low-order blocklist used by Kotlin `Curve25519`.
///
/// CryptoKit is used for Ed25519 sign/verify. Mix wrap hops i>0 need an
/// unclamped accumulated scalar, so DH/blinding use the software ladder.
enum Curve25519Helper {
    static let keyLen = 32

    // MARK: - Public API

    static func generatePrivate() -> Data {
        var s = Data((0..<keyLen).map { _ in UInt8.random(in: 0...255) })
        clampScalar(&s)
        return s
    }

    static func publicFromPrivate(_ priv: Data) -> Data {
        var clamped = priv
        if clamped.count != keyLen { return Data() }
        clampScalar(&clamped)
        return encodeU(mul(decodeScalar(clamped), Fe.u9))
    }

    /// RFC-clamped DH. Nil if peer is low-order or the product is identity.
    static func sharedSecret(priv: Data, peerPublic: Data) -> Data? {
        guard peerPublic.count == keyLen, priv.count == keyLen else { return nil }
        if isLowOrder(peerPublic) { return nil }
        var clamped = priv
        clampScalar(&clamped)
        let ss = encodeU(mul(decodeScalar(clamped), decodeU(peerPublic)))
        if ss.allSatisfy({ $0 == 0 }) { return nil }
        return ss
    }

    /// Unclamped DH for Sphinx hops i>0 (accumulated scalar).
    static func sharedSecretAccumulated(accumulatedScalar: Data, peerPublic: Data) -> Data? {
        guard peerPublic.count == keyLen, accumulatedScalar.count == keyLen else { return nil }
        if isLowOrder(peerPublic) { return nil }
        let ss = encodeU(mul(decodeScalar(accumulatedScalar), decodeU(peerPublic)))
        if ss.allSatisfy({ $0 == 0 }) { return nil }
        return ss
    }

    static func blind(alpha: Data, blind32: Data) -> Data {
        var b = blind32
        clampScalar(&b)
        return encodeU(mul(decodeScalar(b), decodeU(alpha)))
    }

    /// `newPriv = priv * clamp(blind) (mod L)`. Result is NOT clamped.
    static func scalarProduct(_ a: Data, _ b: Data) -> Data {
        precondition(a.count == 32 && b.count == 32)
        var bc = b
        clampScalar(&bc)
        return Scalar.mulModL(a, bc)
    }

    /// RFC 7748 clamp in place.
    static func clampScalar(_ scalar: inout Data) {
        guard scalar.count == 32 else { return }
        scalar[0] &= 0xf8
        scalar[31] &= 0x7f
        scalar[31] |= 0x40
    }

    static func clampScalar(_ scalar: Data) -> Data {
        var s = scalar
        clampScalar(&s)
        return s
    }

    /// libsodium `crypto_sign_ed25519_pk_to_curve25519`.
    static func ed25519PkToX25519Pk(_ ed25519Pk: Data) -> Data? {
        guard ed25519Pk.count == 32 else { return nil }
        var yBytes = [UInt8](ed25519Pk)
        yBytes[31] &= 0x7f
        let y = Fe.fromBytes(Data(yBytes))
        let one = Fe.one
        let denom = Fe.sub(one, y)
        if denom.isZero { return nil }
        let u = Fe.mul(Fe.add(one, y), Fe.invert(denom))
        let out = encodeU(u)
        if isLowOrder(out) { return nil }
        return out
    }

    /// True if `u` is a known low-order Curve25519 u-coordinate (or not 32 bytes).
    static func isLowOrder(_ u: Data) -> Bool {
        guard u.count == 32 else { return true }
        var copy = [UInt8](u)
        copy[31] &= 0x7f
        for bad in lowOrder {
            var diff: UInt8 = 0
            for i in 0..<32 {
                diff |= copy[i] ^ bad[i]
            }
            if diff == 0 { return true }
        }
        return false
    }

    static func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        return a.withUnsafeBytes { ab in
            b.withUnsafeBytes { bb in
                var diff: UInt8 = 0
                for i in 0..<a.count {
                    diff |= ab[i] ^ bb[i]
                }
                return diff == 0
            }
        }
    }

    static func ed25519Sign(privateKey: Curve25519.Signing.PrivateKey, message: Data) -> Data {
        Data(privateKey.signature(for: message))
    }

    static func ed25519Verify(publicKey: Data, signature: Data, message: Data) -> Bool {
        guard publicKey.count == 32, signature.count == 64 else { return false }
        guard let pk = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else {
            return false
        }
        return pk.isValidSignature(signature, for: message)
    }

    static func meshId(ed25519Public: Data) -> Data {
        let digest = SHA256.hash(data: ed25519Public)
        return Data(digest.prefix(16))
    }

    // MARK: - Low-order blocklist (libsodium LE u-coordinates)

    private static let lowOrder: [[UInt8]] = [
        [UInt8](repeating: 0, count: 32),
        { var a = [UInt8](repeating: 0, count: 32); a[0] = 1; return a }(),
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
            0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
            0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
            0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24,
            0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
            0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
            0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
        ],
        { var a = [UInt8](repeating: 0xff, count: 32); a[0] = 0xec; a[31] = 0x7f; return a }(),
        { var a = [UInt8](repeating: 0xff, count: 32); a[0] = 0xed; a[31] = 0x7f; return a }(),
        { var a = [UInt8](repeating: 0xff, count: 32); a[0] = 0xee; a[31] = 0x7f; return a }(),
    ]

    // MARK: - Field / ladder

    private static func mul(_ k: ScalarBits, _ u: Fe) -> Fe {
        var x2 = Fe.one
        var z2 = Fe.zero
        var x3 = u
        var z3 = Fe.one
        var swap: UInt64 = 0
        for t in stride(from: 254, through: 0, by: -1) {
            let kt: UInt64 = k.bit(t)
            swap ^= kt
            Fe.cswap(swap, &x2, &x3)
            Fe.cswap(swap, &z2, &z3)
            swap = kt
            let a = Fe.add(x2, z2)
            let aa = Fe.sq(a)
            let b = Fe.sub(x2, z2)
            let bb = Fe.sq(b)
            let e = Fe.sub(aa, bb)
            let c = Fe.add(x3, z3)
            let d = Fe.sub(x3, z3)
            let da = Fe.mul(d, a)
            let cb = Fe.mul(c, b)
            x3 = Fe.sq(Fe.add(da, cb))
            z3 = Fe.mul(u, Fe.sq(Fe.sub(da, cb)))
            x2 = Fe.mul(aa, bb)
            z2 = Fe.mul(e, Fe.add(aa, Fe.mul(Fe.a24, e)))
        }
        Fe.cswap(swap, &x2, &x3)
        Fe.cswap(swap, &z2, &z3)
        return Fe.mul(x2, Fe.invert(z2))
    }

    private static func decodeScalar(_ s: Data) -> ScalarBits {
        ScalarBits(bytes: [UInt8](s))
    }

    private static func decodeU(_ u: Data) -> Fe {
        var t = [UInt8](u)
        if t.count != 32 { t = Array(t.prefix(32) + [UInt8](repeating: 0, count: max(0, 32 - t.count))) }
        t[31] &= 0x7f
        return Fe.fromBytes(Data(t))
    }

    private static func encodeU(_ u: Fe) -> Data {
        u.toBytes()
    }
}

// MARK: - 51-bit field element (2^255-19)

private struct Fe {
    var v: (UInt64, UInt64, UInt64, UInt64, UInt64)

    static let zero = Fe(v: (0, 0, 0, 0, 0))
    static let one = Fe(v: (1, 0, 0, 0, 0))
    static let u9 = Fe(v: (9, 0, 0, 0, 0))
    static let a24 = Fe(v: (121_665, 0, 0, 0, 0))

    var isZero: Bool {
        let b = toBytes()
        return b.allSatisfy { $0 == 0 }
    }

    static func add(_ a: Fe, _ b: Fe) -> Fe {
        Fe(v: (a.v.0 &+ b.v.0, a.v.1 &+ b.v.1, a.v.2 &+ b.v.2, a.v.3 &+ b.v.3, a.v.4 &+ b.v.4))
    }

    static func sub(_ a: Fe, _ b: Fe) -> Fe {
        // add 2p before subtract to stay non-negative in limbs
        var r = Fe(v: (
            a.v.0 &+ 0xFFFFFFFFFFFDA &- b.v.0,
            a.v.1 &+ 0xFFFFFFFFFFFFE &- b.v.1,
            a.v.2 &+ 0xFFFFFFFFFFFFE &- b.v.2,
            a.v.3 &+ 0xFFFFFFFFFFFFE &- b.v.3,
            a.v.4 &+ 0xFFFFFFFFFFFFE &- b.v.4
        ))
        r.carry()
        return r
    }

    static func mul(_ a: Fe, _ b: Fe) -> Fe {
        let a0 = a.v.0, a1 = a.v.1, a2 = a.v.2, a3 = a.v.3, a4 = a.v.4
        let b0 = b.v.0, b1 = b.v.1, b2 = b.v.2, b3 = b.v.3, b4 = b.v.4
        // 51-bit limbs → 102-bit products. Accumulators as (lo, hi) UInt64 pairs.
        var lo = [UInt64](repeating: 0, count: 9)
        var hi = [UInt64](repeating: 0, count: 9)
        func madd(_ i: Int, _ x: UInt64, _ y: UInt64) {
            let p = wmul(x, y)
            let (s, c1) = lo[i].addingReportingOverflow(p.lo)
            lo[i] = s
            let (h, c2) = hi[i].addingReportingOverflow(p.hi &+ (c1 ? 1 : 0))
            hi[i] = h
            if c2 { /* 51×51×few never overflows 128+ */ }
        }
        madd(0, a0, b0)
        madd(1, a0, b1); madd(1, a1, b0)
        madd(2, a0, b2); madd(2, a1, b1); madd(2, a2, b0)
        madd(3, a0, b3); madd(3, a1, b2); madd(3, a2, b1); madd(3, a3, b0)
        madd(4, a0, b4); madd(4, a1, b3); madd(4, a2, b2); madd(4, a3, b1); madd(4, a4, b0)
        madd(5, a1, b4); madd(5, a2, b3); madd(5, a3, b2); madd(5, a4, b1)
        madd(6, a2, b4); madd(6, a3, b3); madd(6, a4, b2)
        madd(7, a3, b4); madd(7, a4, b3)
        madd(8, a4, b4)
        // fold 2^255 ≡ 19 (limb 5 is 2^{255})
        for src in 5...8 {
            let dst = src - 5
            let p = wmul(lo[src], 19)
            let extra = wmul(hi[src], 19)
            let (s, c1) = lo[dst].addingReportingOverflow(p.lo)
            lo[dst] = s
            var h = hi[dst] &+ p.hi &+ (c1 ? 1 : 0)
            h = h &+ extra.lo
            hi[dst] = h
            // extra.hi is 0 because hi[src] is small after 51-bit products
        }
        var r = Fe(v: (0, 0, 0, 0, 0))
        var carryLo: UInt64 = 0
        var carryHi: UInt64 = 0
        func take(_ idx: Int) -> UInt64 {
            let (s, c) = lo[idx].addingReportingOverflow(carryLo)
            var h = hi[idx] &+ carryHi &+ (c ? 1 : 0)
            let mask: UInt64 = (1 << 51) - 1
            let out = s & mask
            carryLo = (s >> 51) | (h << 13)
            carryHi = h >> 51
            _ = h
            return out
        }
        r.v.0 = take(0)
        r.v.1 = take(1)
        r.v.2 = take(2)
        r.v.3 = take(3)
        r.v.4 = take(4)
        r.v.0 &+= carryLo * 19
        r.carry()
        return r
    }

    /// 64×64 → 128-bit product.
    static func wmul(_ x: UInt64, _ y: UInt64) -> (lo: UInt64, hi: UInt64) {
        let x0 = x & 0xffff_ffff
        let x1 = x >> 32
        let y0 = y & 0xffff_ffff
        let y1 = y >> 32
        let p00 = x0 * y0
        let p01 = x0 * y1
        let p10 = x1 * y0
        let p11 = x1 * y1
        var mid = (p00 >> 32) &+ (p01 & 0xffff_ffff) &+ (p10 & 0xffff_ffff)
        let lo = (p00 & 0xffff_ffff) | (mid << 32)
        mid >>= 32
        let hi = p11 &+ (p01 >> 32) &+ (p10 >> 32) &+ mid
        return (lo, hi)
    }

    static func sq(_ a: Fe) -> Fe { mul(a, a) }

    static func invert(_ z: Fe) -> Fe {
        // z^(p-2) with p-2 = 2^255 - 21
        var t0 = sq(z)
        var t1 = sq(t0)
        t1 = sq(t1)
        t1 = mul(z, t1)
        t0 = mul(t0, t1)
        var t2 = sq(t0)
        t1 = mul(t1, t2)
        t2 = sq(t1)
        for _ in 1..<5 { t2 = sq(t2) }
        t1 = mul(t2, t1)
        t2 = sq(t1)
        for _ in 1..<10 { t2 = sq(t2) }
        t2 = mul(t2, t1)
        var t3 = sq(t2)
        for _ in 1..<20 { t3 = sq(t3) }
        t2 = mul(t3, t2)
        t2 = sq(t2)
        for _ in 1..<10 { t2 = sq(t2) }
        t1 = mul(t2, t1)
        t2 = sq(t1)
        for _ in 1..<50 { t2 = sq(t2) }
        t2 = mul(t2, t1)
        t3 = sq(t2)
        for _ in 1..<100 { t3 = sq(t3) }
        t2 = mul(t3, t2)
        t2 = sq(t2)
        for _ in 1..<50 { t2 = sq(t2) }
        t1 = mul(t2, t1)
        t1 = sq(t1)
        for _ in 1..<5 { t1 = sq(t1) }
        return mul(t1, t0)
    }

    static func cswap(_ swap: UInt64, _ a: inout Fe, _ b: inout Fe) {
        let mask: UInt64 = 0 &- (swap & 1)
        var t = a.v.0 ^ b.v.0; t &= mask; a.v.0 ^= t; b.v.0 ^= t
        t = a.v.1 ^ b.v.1; t &= mask; a.v.1 ^= t; b.v.1 ^= t
        t = a.v.2 ^ b.v.2; t &= mask; a.v.2 ^= t; b.v.2 ^= t
        t = a.v.3 ^ b.v.3; t &= mask; a.v.3 ^= t; b.v.3 ^= t
        t = a.v.4 ^ b.v.4; t &= mask; a.v.4 ^= t; b.v.4 ^= t
    }

    mutating func carry() {
        let mask: UInt64 = (1 << 51) - 1
        v.1 &+= v.0 >> 51; v.0 &= mask
        v.2 &+= v.1 >> 51; v.1 &= mask
        v.3 &+= v.2 >> 51; v.2 &= mask
        v.4 &+= v.3 >> 51; v.3 &= mask
        v.0 &+= (v.4 >> 51) * 19; v.4 &= mask
        v.1 &+= v.0 >> 51; v.0 &= mask
    }

    static func fromBytes(_ d: Data) -> Fe {
        var b = [UInt8](repeating: 0, count: 32)
        let n = min(32, d.count)
        d.copyBytes(to: &b, count: n)
        b[31] &= 0x7f
        func load64(_ i: Int) -> UInt64 {
            var r: UInt64 = 0
            for j in 0..<8 where i + j < 32 {
                r |= UInt64(b[i + j]) << (8 * j)
            }
            return r
        }
        let mask: UInt64 = (1 << 51) - 1
        return Fe(v: (
            load64(0) & mask,
            (load64(6) >> 3) & mask,
            (load64(12) >> 6) & mask,
            (load64(19) >> 1) & mask,
            (load64(24) >> 4) & mask
        ))
    }

    func toBytes() -> Data {
        var t = self
        t.carry()
        t.carry()
        // fully reduce
        var c = Fe(v: (t.v.0 &+ 19, t.v.1, t.v.2, t.v.3, t.v.4))
        c.carry()
        let mask: UInt64 = 0 &- ((c.v.4 >> 51) & 1) // if overflowed 2^255, take c-2p+19 path
        // Constant-time reduce: if t+19 carries out of limb4, t was >= p.
        var out = t
        let overflow = (c.v.4 >> 51) != 0
        if overflow {
            out = Fe(v: (c.v.0, c.v.1, c.v.2, c.v.3, c.v.4 & ((1 << 51) - 1)))
        }
        _ = mask
        var b = [UInt8](repeating: 0, count: 32)
        func store(_ v: UInt64, _ off: Int) {
            var x = v
            for i in 0..<8 {
                if off + i < 32 {
                    b[off + i] |= UInt8(truncatingIfNeeded: x)
                }
                x >>= 8
            }
        }
        // pack 51-bit limbs
        let l0 = out.v.0
        let l1 = out.v.1
        let l2 = out.v.2
        let l3 = out.v.3
        let l4 = out.v.4
        b[0] = UInt8(truncatingIfNeeded: l0)
        b[1] = UInt8(truncatingIfNeeded: l0 >> 8)
        b[2] = UInt8(truncatingIfNeeded: l0 >> 16)
        b[3] = UInt8(truncatingIfNeeded: l0 >> 24)
        b[4] = UInt8(truncatingIfNeeded: l0 >> 32)
        b[5] = UInt8(truncatingIfNeeded: l0 >> 40)
        b[6] = UInt8(truncatingIfNeeded: (l0 >> 48) | (l1 << 3))
        b[7] = UInt8(truncatingIfNeeded: l1 >> 5)
        b[8] = UInt8(truncatingIfNeeded: l1 >> 13)
        b[9] = UInt8(truncatingIfNeeded: l1 >> 21)
        b[10] = UInt8(truncatingIfNeeded: l1 >> 29)
        b[11] = UInt8(truncatingIfNeeded: l1 >> 37)
        b[12] = UInt8(truncatingIfNeeded: (l1 >> 45) | (l2 << 6))
        b[13] = UInt8(truncatingIfNeeded: l2 >> 2)
        b[14] = UInt8(truncatingIfNeeded: l2 >> 10)
        b[15] = UInt8(truncatingIfNeeded: l2 >> 18)
        b[16] = UInt8(truncatingIfNeeded: l2 >> 26)
        b[17] = UInt8(truncatingIfNeeded: l2 >> 34)
        b[18] = UInt8(truncatingIfNeeded: l2 >> 42)
        b[19] = UInt8(truncatingIfNeeded: (l2 >> 50) | (l3 << 1))
        b[20] = UInt8(truncatingIfNeeded: l3 >> 7)
        b[21] = UInt8(truncatingIfNeeded: l3 >> 15)
        b[22] = UInt8(truncatingIfNeeded: l3 >> 23)
        b[23] = UInt8(truncatingIfNeeded: l3 >> 31)
        b[24] = UInt8(truncatingIfNeeded: l3 >> 39)
        b[25] = UInt8(truncatingIfNeeded: (l3 >> 47) | (l4 << 4))
        b[26] = UInt8(truncatingIfNeeded: l4 >> 4)
        b[27] = UInt8(truncatingIfNeeded: l4 >> 12)
        b[28] = UInt8(truncatingIfNeeded: l4 >> 20)
        b[29] = UInt8(truncatingIfNeeded: l4 >> 28)
        b[30] = UInt8(truncatingIfNeeded: l4 >> 36)
        b[31] = UInt8(truncatingIfNeeded: l4 >> 44) & 0x7f
        return Data(b)
    }
}

private struct ScalarBits {
    let bytes: [UInt8]
    func bit(_ i: Int) -> UInt64 {
        let byte = bytes[i / 8]
        return UInt64((byte >> (i % 8)) & 1)
    }
}

/// Group order L = 2^252 + 27742317777372353535851937790883648493
private enum Scalar {
    static let L: [UInt8] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    ]

    static func mulModL(_ a: Data, _ b: Data) -> Data {
        let aa = [UInt8](a), bb = [UInt8](b)
        var acc = [UInt64](repeating: 0, count: 64)
        for i in 0..<32 {
            for j in 0..<32 {
                acc[i + j] += UInt64(aa[i]) * UInt64(bb[j])
            }
        }
        var prod = [UInt8](repeating: 0, count: 64)
        var carry: UInt64 = 0
        for i in 0..<64 {
            let v = acc[i] + carry
            prod[i] = UInt8(truncatingIfNeeded: v)
            carry = v >> 8
        }
        return Data(reduceModL(prod))
    }

    /// Reduce 64-byte LE integer modulo L via bit-by-bit subtraction.
    private static func reduceModL(_ x: [UInt8]) -> [UInt8] {
        var n = x
        // 512-bit → reduce from high bit 511 down to 253 (L ~ 2^252)
        for bit in stride(from: 511, through: 253, by: -1) {
            if getBit(n, bit) {
                subtractShiftedL(&n, shift: bit - 252)
            }
        }
        // final subtract if n >= L
        if compare(n, L) >= 0 {
            _ = sub(&n, L)
        }
        return Array(n.prefix(32))
    }

    private static func getBit(_ n: [UInt8], _ bit: Int) -> Bool {
        let i = bit / 8
        if i >= n.count { return false }
        return ((n[i] >> (bit % 8)) & 1) != 0
    }

    private static func subtractShiftedL(_ n: inout [UInt8], shift: Int) {
        // subtract L << shift. shift is in bits relative to 2^252, so total shift = shift
        var borrow: Int = 0
        for i in 0..<64 {
            var src: Int = 0
            let bitOff = shift
            let srcByte = i - bitOff / 8
            let srcBit = bitOff % 8
            if srcByte >= 0 && srcByte < 32 {
                src = Int(L[srcByte]) << srcBit
                if srcBit != 0 && srcByte + 1 < 32 {
                    src |= Int(L[srcByte + 1]) >> (8 - srcBit)
                } else if srcBit != 0 && srcByte + 1 == 32 {
                    // high limb of L is 0x10; already in L[31]
                }
                src &= 0xff
            } else if srcByte == -1 && srcBit != 0 {
                src = (Int(L[0]) >> (8 - srcBit)) & 0xff
            }
            let diff = Int(n[i]) - src - borrow
            if diff < 0 {
                n[i] = UInt8(truncatingIfNeeded: diff + 256)
                borrow = 1
            } else {
                n[i] = UInt8(diff)
                borrow = 0
            }
        }
        if borrow != 0 {
            // underflow: add back (should not happen if bit test was correct after reduce)
            addShiftedL(&n, shift: shift)
        }
    }

    private static func addShiftedL(_ n: inout [UInt8], shift: Int) {
        var carry = 0
        for i in 0..<64 {
            var src = 0
            let srcByte = i - shift / 8
            let srcBit = shift % 8
            if srcByte >= 0 && srcByte < 32 {
                src = Int(L[srcByte]) << srcBit
                if srcBit != 0 && srcByte + 1 < 32 {
                    src |= Int(L[srcByte + 1]) >> (8 - srcBit)
                }
                src &= 0xff
            }
            let sum = Int(n[i]) + src + carry
            n[i] = UInt8(truncatingIfNeeded: sum)
            carry = sum >> 8
        }
    }

    private static func compare(_ a: [UInt8], _ b: [UInt8]) -> Int {
        let n = max(a.count, b.count)
        for i in stride(from: n - 1, through: 0, by: -1) {
            let av = i < a.count ? a[i] : 0
            let bv = i < b.count ? b[i] : 0
            if av > bv { return 1 }
            if av < bv { return -1 }
        }
        return 0
    }

    private static func sub(_ a: inout [UInt8], _ b: [UInt8]) -> Int {
        var borrow = 0
        for i in 0..<a.count {
            let bv = i < b.count ? Int(b[i]) : 0
            let diff = Int(a[i]) - bv - borrow
            if diff < 0 {
                a[i] = UInt8(truncatingIfNeeded: diff + 256)
                borrow = 1
            } else {
                a[i] = UInt8(diff)
                borrow = 0
            }
        }
        return borrow
    }
}
