import CryptoKit
import Foundation

/// RFC 7539 ChaCha20 keystream XOR (length-preserving SPRP), matching Kotlin `ChaCha20`.
/// Not AEAD. CryptoKit `ChaChaPoly` is available via `aeadSeal`/`aeadOpen` for non-Sphinx uses.
enum ChaCha20 {
    static let keyLen = 32
    static let nonceLen = 12
    static let blockLen = 64
    static let defaultCounter: UInt32 = 1

    private static let sigma0: UInt32 = 0x6170_7865
    private static let sigma1: UInt32 = 0x3320_646e
    private static let sigma2: UInt32 = 0x7962_2d32
    private static let sigma3: UInt32 = 0x6b20_6574

    /// XOR `data` with ChaCha20 keystream. Counter defaults to 1 (RFC 7539 §2.8).
    static func xor(key: Data, nonce12: Data, data: Data, counter: UInt32 = defaultCounter) -> Data {
        precondition(key.count == keyLen)
        precondition(nonce12.count == nonceLen)
        var out = [UInt8](data)
        var ks = [UInt8](repeating: 0, count: blockLen)
        var offset = 0
        var ctr = counter
        let keyBytes = [UInt8](key)
        let nonceBytes = [UInt8](nonce12)
        while offset < out.count {
            if offset > 0 && ctr == 0 {
                preconditionFailure("ChaCha20 counter wrapped")
            }
            chachaBlock(out: &ks, key: keyBytes, nonce: nonceBytes, counter: ctr)
            let n = min(blockLen, out.count - offset)
            for i in 0..<n {
                out[offset + i] ^= ks[i]
            }
            offset += n
            ctr &+= 1
        }
        ks.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
        return Data(out)
    }

    /// ChaCha20-Poly1305 AEAD via CryptoKit. Not used on the Sphinx mix wire.
    static func aeadSeal(key: Data, nonce12: Data, plaintext: Data, aad: Data) throws -> Data {
        let sealed = try ChaChaPoly.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: ChaChaPoly.Nonce(data: nonce12),
            authenticating: aad
        )
        return sealed.ciphertext + sealed.tag
    }

    static func aeadOpen(key: Data, nonce12: Data, ciphertextAndTag: Data, aad: Data) throws -> Data {
        guard ciphertextAndTag.count >= 16 else { throw CryptoKitError.incorrectParameterSize }
        let ct = ciphertextAndTag.dropLast(16)
        let tag = ciphertextAndTag.suffix(16)
        let box = try ChaChaPoly.SealedBox(
            nonce: ChaChaPoly.Nonce(data: nonce12),
            ciphertext: ct,
            tag: tag
        )
        return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }

    private static func chachaBlock(out: inout [UInt8], key: [UInt8], nonce: [UInt8], counter: UInt32) {
        let k0 = leU32(key, 0), k1 = leU32(key, 4), k2 = leU32(key, 8), k3 = leU32(key, 12)
        let k4 = leU32(key, 16), k5 = leU32(key, 20), k6 = leU32(key, 24), k7 = leU32(key, 28)
        let n0 = leU32(nonce, 0), n1 = leU32(nonce, 4), n2 = leU32(nonce, 8)
        var x0 = sigma0, x1 = sigma1, x2 = sigma2, x3 = sigma3
        var x4 = k0, x5 = k1, x6 = k2, x7 = k3
        var x8 = k4, x9 = k5, x10 = k6, x11 = k7
        var x12 = counter, x13 = n0, x14 = n1, x15 = n2
        for _ in 0..<10 {
            quarter(&x0, &x4, &x8, &x12)
            quarter(&x1, &x5, &x9, &x13)
            quarter(&x2, &x6, &x10, &x14)
            quarter(&x3, &x7, &x11, &x15)
            quarter(&x0, &x5, &x10, &x15)
            quarter(&x1, &x6, &x11, &x12)
            quarter(&x2, &x7, &x8, &x13)
            quarter(&x3, &x4, &x9, &x14)
        }
        storeU32(&out, 0, x0 &+ sigma0); storeU32(&out, 4, x1 &+ sigma1)
        storeU32(&out, 8, x2 &+ sigma2); storeU32(&out, 12, x3 &+ sigma3)
        storeU32(&out, 16, x4 &+ k0); storeU32(&out, 20, x5 &+ k1)
        storeU32(&out, 24, x6 &+ k2); storeU32(&out, 28, x7 &+ k3)
        storeU32(&out, 32, x8 &+ k4); storeU32(&out, 36, x9 &+ k5)
        storeU32(&out, 40, x10 &+ k6); storeU32(&out, 44, x11 &+ k7)
        storeU32(&out, 48, x12 &+ counter); storeU32(&out, 52, x13 &+ n0)
        storeU32(&out, 56, x14 &+ n1); storeU32(&out, 60, x15 &+ n2)
    }

    private static func quarter(_ a: inout UInt32, _ b: inout UInt32, _ c: inout UInt32, _ d: inout UInt32) {
        a &+= b; d ^= a; d = rotl(d, 16)
        c &+= d; b ^= c; b = rotl(b, 12)
        a &+= b; d ^= a; d = rotl(d, 8)
        c &+= d; b ^= c; b = rotl(b, 7)
    }

    private static func rotl(_ v: UInt32, _ n: UInt32) -> UInt32 {
        (v << n) | (v >> (32 - n))
    }

    private static func leU32(_ b: [UInt8], _ off: Int) -> UInt32 {
        UInt32(b[off])
            | (UInt32(b[off + 1]) << 8)
            | (UInt32(b[off + 2]) << 16)
            | (UInt32(b[off + 3]) << 24)
    }

    private static func storeU32(_ out: inout [UInt8], _ off: Int, _ v: UInt32) {
        out[off] = UInt8(truncatingIfNeeded: v)
        out[off + 1] = UInt8(truncatingIfNeeded: v >> 8)
        out[off + 2] = UInt8(truncatingIfNeeded: v >> 16)
        out[off + 3] = UInt8(truncatingIfNeeded: v >> 24)
    }
}
