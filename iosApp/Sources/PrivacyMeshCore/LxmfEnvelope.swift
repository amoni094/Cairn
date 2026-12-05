import CryptoKit
import Foundation
import Security

/// LXMF sealed envelope. v2 (0xA2) is ephemeral-static X25519 + AES-GCM,
/// matching Kotlin `LxmfSealedEnvelope` (AES-GCM, not ChaChaPoly — wire compatible).
enum LxmfEnvelope {
    static let versionV1: UInt8 = 0xA1
    static let versionV2: UInt8 = 0xA2
    static let versionLen = 1
    static let x25519Len = 32
    static let ephLen = 32
    static let sessionKeyLen = 32
    static let nonceLen = 12
    static let gcmTagLen = 16
    static let infoV1 = "lxmf-sealed-v1"
    static let infoV2Prefix = "lxmf-sealed-v2"
    static let maxBucket = 96

    struct Envelope {
        var ciphertext: Data
        var nonce: Data
        var isV2: Bool
    }

    static func sealV2(recipientPublic: Data, plaintext: Data) -> Envelope? {
        guard recipientPublic.count == x25519Len else { return nil }
        let ephPriv = Curve25519Helper.generatePrivate()
        let ephPub = Curve25519Helper.publicFromPrivate(ephPriv)
        guard let ss = Curve25519Helper.sharedSecret(priv: ephPriv, peerPublic: recipientPublic) else {
            return nil
        }
        let info = Data(infoV2Prefix.utf8) + recipientPublic
        var nonce = Data(count: nonceLen)
        nonce.withUnsafeMutableBytes { buf in
            _ = SecRandomCopyBytes(kSecRandomDefault, nonceLen, buf.baseAddress!)
        }
        let key = HkdfHelper.derive(ikm: ss, info: info, length: sessionKeyLen)
        let aad = Data([versionV2]) + ephPub
        guard let padded = padToNextBucket(plaintext) else { return nil }
        guard let ct = aeadEncrypt(key: key, nonce: nonce, plain: padded, aad: aad) else { return nil }
        return Envelope(ciphertext: ephPub + ct, nonce: nonce, isV2: true)
    }

    static func openV2(recipientPrivate: Data, envelope: Envelope) -> Data? {
        guard envelope.nonce.count == nonceLen else { return nil }
        guard envelope.ciphertext.count >= ephLen + gcmTagLen else { return nil }
        guard recipientPrivate.count == x25519Len else { return nil }
        let ephPub = envelope.ciphertext.prefix(ephLen)
        let ct = envelope.ciphertext.dropFirst(ephLen)
        let recipientPublic = Curve25519Helper.publicFromPrivate(recipientPrivate)
        guard let ss = Curve25519Helper.sharedSecret(priv: recipientPrivate, peerPublic: Data(ephPub)) else {
            return nil
        }
        let info = Data(infoV2Prefix.utf8) + recipientPublic
        let key = HkdfHelper.derive(ikm: ss, info: info, length: sessionKeyLen)
        let aad = Data([versionV2]) + ephPub
        guard let padded = aeadDecrypt(key: key, nonce: envelope.nonce, ct: Data(ct), aad: aad) else {
            return nil
        }
        return unpad(padded)
    }

    static func encode(_ envelope: Envelope) -> Data {
        if envelope.isV2 {
            return Data([versionV2])
                + envelope.ciphertext.prefix(ephLen)
                + envelope.nonce
                + envelope.ciphertext.dropFirst(ephLen)
        }
        return Data([versionV1]) + envelope.nonce + envelope.ciphertext
    }

    static func decode(_ wire: Data) -> Envelope? {
        guard !wire.isEmpty else { return nil }
        switch wire[0] {
        case versionV1:
            guard wire.count >= versionLen + nonceLen + gcmTagLen else { return nil }
            let nonce = wire.subdata(in: versionLen..<(versionLen + nonceLen))
            let ct = wire.subdata(in: (versionLen + nonceLen)..<wire.count)
            return Envelope(ciphertext: ct, nonce: nonce, isV2: false)
        case versionV2:
            let minLen = versionLen + ephLen + nonceLen + gcmTagLen
            guard wire.count >= minLen else { return nil }
            let eph = wire.subdata(in: versionLen..<(versionLen + ephLen))
            let nonceOff = versionLen + ephLen
            let nonce = wire.subdata(in: nonceOff..<(nonceOff + nonceLen))
            let ct = wire.subdata(in: (nonceOff + nonceLen)..<wire.count)
            return Envelope(ciphertext: eph + ct, nonce: nonce, isV2: true)
        default:
            return nil
        }
    }

    static func open(recipientPrivate: Data, envelope: Envelope) -> Data? {
        if envelope.isV2 { return openV2(recipientPrivate: recipientPrivate, envelope: envelope) }
        return nil
    }

    private static func padToNextBucket(_ plain: Data) -> Data? {
        let maxEncodedOverhead = versionLen + ephLen + nonceLen + gcmTagLen
        let maxPadded = SphinxLayer.destCoveredLen - maxEncodedOverhead
        let needed = plain.count + 1
        if needed > maxBucket { return nil }
        if maxBucket > maxPadded { return nil }
        let buckets = [32, 64, maxBucket]
        guard let target = buckets.first(where: { $0 >= needed }) else { return nil }
        var out = Data(count: target)
        out[0] = UInt8(plain.count)
        if !plain.isEmpty {
            out.replaceSubrange(1..<(1 + plain.count), with: plain)
        }
        return out
    }

    private static func unpad(_ plain: Data) -> Data {
        guard !plain.isEmpty else { return plain }
        let n = Int(plain[0])
        if n + 1 > plain.count { return Data() }
        return plain.subdata(in: 1..<(1 + n))
    }

    private static func aeadEncrypt(key: Data, nonce: Data, plain: Data, aad: Data) -> Data? {
        do {
            let sealed = try AES.GCM.seal(
                plain,
                using: SymmetricKey(data: key),
                nonce: AES.GCM.Nonce(data: nonce),
                authenticating: aad
            )
            return sealed.ciphertext + sealed.tag
        } catch {
            return nil
        }
    }

    private static func aeadDecrypt(key: Data, nonce: Data, ct: Data, aad: Data) -> Data? {
        guard ct.count >= gcmTagLen else { return nil }
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: nonce),
                ciphertext: ct.dropLast(gcmTagLen),
                tag: ct.suffix(gcmTagLen)
            )
            return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
        } catch {
            return nil
        }
    }
}
