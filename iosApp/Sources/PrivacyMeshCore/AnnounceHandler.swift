import CryptoKit
import Foundation

/// Signed announce parse + TOFU pin. Fail-closed on signature failure.
/// Wire layout matches Kotlin `AnnounceHandler`.
final class AnnounceHandler {
    static let meshIdLen = 16
    static let mixPkLen = 32
    static let flagsOffset = meshIdLen + mixPkLen // 48
    static let epochOffset = flagsOffset + 1 // 49
    static let epochLen = 4
    static let signPkOffset = epochOffset + epochLen // 53
    static let signPkLen = 32
    static let jurisdictionLenOffset = signPkOffset + signPkLen // 85
    static let jurisdictionDataOffset = jurisdictionLenOffset + 2 // 87
    static let maxJurisdictionLen = 8
    static let relayPkLen = 32
    static let sigLen = 64
    static let minSignedLen = jurisdictionDataOffset + sigLen // 151
    static let windowMs: TimeInterval = 60
    static let maxRateKeys = 4096

    struct MixCapablePeer {
        var meshId: Data
        var mixPublicKey: Data
        var isMixCapable: Bool
        var isInternetCapable: Bool
        var jurisdiction: String?
        var relayPublicKey: Data?
        var signatureValid: Bool
        var signPublicKey: Data
        var lastSeen: Date
        var isRfBearer: Bool
    }

    private var tofu: [String: Data] = [:]
    private var lastSeen: [String: Date] = [:]
    private var counts: [String: Int] = [:]
    private let lock = NSLock()

    /// Parse, verify, TOFU-pin. Nil if invalid or unverifiable.
    func parse(_ raw: Data, isRfBearer: Bool = true) -> MixCapablePeer? {
        guard raw.count >= Self.minSignedLen else { return nil }
        let key = raw.prefix(16).map { String(format: "%02x", $0) }.joined()
        let now = Date()
        lock.lock()
        if lastSeen.count > 1024 {
            let cutoff = now.addingTimeInterval(-2 * Self.windowMs)
            lastSeen = lastSeen.filter { $0.value >= cutoff }
            counts = counts.filter { lastSeen[$0.key] != nil }
        }
        if lastSeen.count >= Self.maxRateKeys && lastSeen[key] == nil {
            if let oldest = lastSeen.min(by: { $0.value < $1.value })?.key {
                lastSeen.removeValue(forKey: oldest)
                counts.removeValue(forKey: oldest)
            }
        }
        let last = lastSeen[key] ?? .distantPast
        let count: Int
        if now.timeIntervalSince(last) > Self.windowMs {
            lastSeen[key] = now
            count = 1
        } else {
            count = (counts[key] ?? 0) + 1
        }
        counts[key] = count
        lock.unlock()
        if count > 10 { return nil }

        guard let parsed = decode(raw, isRfBearer: isRfBearer) else { return nil }
        if let pin = Curve25519Helper.ed25519PkToX25519Pk(parsed.signPublicKey) {
            let hex = parsed.meshId.map { String(format: "%02x", $0) }.joined()
            lock.lock()
            if let existing = tofu[hex], !Curve25519Helper.constantTimeEquals(existing, pin) {
                lock.unlock()
                return parsed
            }
            if tofu[hex] == nil {
                tofu[hex] = pin
            }
            lock.unlock()
        }
        return parsed
    }

    func pinnedX25519(meshId: Data) -> Data? {
        let hex = meshId.map { String(format: "%02x", $0) }.joined()
        lock.lock(); defer { lock.unlock() }
        return tofu[hex]
    }

    static func epochDay(_ date: Date = Date()) -> Int {
        Int(date.timeIntervalSince1970 / 86_400)
    }

    static func signedPreimage(
        meshId: Data,
        mixPublicKey: Data,
        flags: UInt8,
        epochDay: Int,
        jurisdiction: Data,
        signPublicKey: Data
    ) -> Data {
        var md = SHA256()
        md.update(data: meshId)
        md.update(data: mixPublicKey)
        md.update(data: Data([flags]))
        md.update(data: u32(epochDay))
        md.update(data: signPublicKey)
        md.update(data: jurisdiction)
        return Data(md.finalize())
    }

    static func buildSigned(
        meshId: Data,
        mixPublicKey: Data,
        flags: UInt8,
        epochDay: Int,
        signPublicKey: Data,
        jurisdiction: Data,
        relayPublicKey: Data?,
        signingKey: Curve25519.Signing.PrivateKey
    ) -> Data {
        let pre = signedPreimage(
            meshId: meshId,
            mixPublicKey: mixPublicKey,
            flags: flags,
            epochDay: epochDay,
            jurisdiction: jurisdiction,
            signPublicKey: signPublicKey
        )
        let sig = Curve25519Helper.ed25519Sign(privateKey: signingKey, message: pre)
        return encode(
            meshId: meshId,
            mixPublicKey: mixPublicKey,
            flags: flags,
            epochDay: epochDay,
            signPublicKey: signPublicKey,
            jurisdiction: jurisdiction,
            relayPublicKey: relayPublicKey,
            signature: sig
        )
    }

    private func decode(_ raw: Data, isRfBearer: Bool) -> MixCapablePeer? {
        let body = raw.count - Self.sigLen
        guard body >= Self.jurisdictionDataOffset else { return nil }
        let signature = raw.suffix(Self.sigLen)
        let meshId = raw.subdata(in: 0..<Self.meshIdLen)
        let mixPk = raw.subdata(in: Self.meshIdLen..<Self.flagsOffset)
        let flags = raw[Self.flagsOffset]
        let isMix = (flags & 0x01) != 0
        let isInternet = (flags & 0x02) != 0
        let epoch = readU32(raw, Self.epochOffset)
        let signPk = raw.subdata(in: Self.signPkOffset..<(Self.signPkOffset + Self.signPkLen))
        if meshId.allSatisfy({ $0 == 0 }) { return nil }
        if signPk.allSatisfy({ $0 == 0 }) { return nil }
        if Curve25519Helper.isLowOrder(mixPk) { return nil }

        let jurLen = (Int(raw[Self.jurisdictionLenOffset]) << 8) | Int(raw[Self.jurisdictionLenOffset + 1])
        if jurLen > Self.maxJurisdictionLen { return nil }
        let jEnd = Self.jurisdictionDataOffset + jurLen
        if body < jEnd { return nil }
        let jurBytes = jurLen > 0 ? raw.subdata(in: Self.jurisdictionDataOffset..<jEnd) : Data()
        var jurisdiction: String?
        if !jurBytes.isEmpty {
            let s = String(data: jurBytes, encoding: .ascii)?
                .uppercased()
                .filter { $0.isLetter }
                .prefix(Self.maxJurisdictionLen)
            if let s, !s.isEmpty { jurisdiction = String(s) }
        }
        var relayPublicKey: Data?
        if isInternet {
            if body < jEnd + Self.relayPkLen { return nil }
            relayPublicKey = raw.subdata(in: jEnd..<(jEnd + Self.relayPkLen))
            if relayPublicKey?.allSatisfy({ $0 == 0 }) == true { relayPublicKey = nil }
            if let r = relayPublicKey, Curve25519Helper.isLowOrder(r) { return nil }
        }
        let today = Self.epochDay()
        if abs(epoch - today) > 1 { return nil }

        let preimage = Self.signedPreimage(
            meshId: meshId,
            mixPublicKey: mixPk,
            flags: flags,
            epochDay: epoch,
            jurisdiction: jurBytes,
            signPublicKey: signPk
        )
        // Fail-closed: CryptoKit must verify.
        guard Curve25519Helper.ed25519Verify(publicKey: signPk, signature: Data(signature), message: preimage) else {
            return nil
        }
        let expected = Curve25519Helper.meshId(ed25519Public: signPk)
        if !Curve25519Helper.constantTimeEquals(meshId, expected) { return nil }

        return MixCapablePeer(
            meshId: meshId,
            mixPublicKey: mixPk,
            isMixCapable: isMix,
            isInternetCapable: isInternet,
            jurisdiction: jurisdiction,
            relayPublicKey: relayPublicKey,
            signatureValid: true,
            signPublicKey: signPk,
            lastSeen: Date(),
            isRfBearer: isRfBearer
        )
    }

    static func encode(
        meshId: Data,
        mixPublicKey: Data,
        flags: UInt8,
        epochDay: Int,
        signPublicKey: Data,
        jurisdiction: Data,
        relayPublicKey: Data?,
        signature: Data
    ) -> Data {
        let jur = jurisdiction.prefix(maxJurisdictionLen)
        let internet = (flags & 0x02) != 0
        let relay: Data? = internet ? (relayPublicKey ?? Data(count: relayPkLen)) : nil
        let size = jurisdictionDataOffset + jur.count + (relay?.count ?? 0) + sigLen
        var out = Data(count: size)
        out.replaceSubrange(0..<meshIdLen, with: meshId)
        out.replaceSubrange(meshIdLen..<flagsOffset, with: mixPublicKey)
        out[flagsOffset] = flags
        out.replaceSubrange(epochOffset..<(epochOffset + 4), with: u32(epochDay))
        out.replaceSubrange(signPkOffset..<(signPkOffset + signPkLen), with: signPublicKey)
        out[jurisdictionLenOffset] = UInt8((jur.count >> 8) & 0xff)
        out[jurisdictionLenOffset + 1] = UInt8(jur.count & 0xff)
        if !jur.isEmpty {
            out.replaceSubrange(jurisdictionDataOffset..<(jurisdictionDataOffset + jur.count), with: jur)
        }
        var cursor = jurisdictionDataOffset + jur.count
        if let relay {
            out.replaceSubrange(cursor..<(cursor + relayPkLen), with: relay)
            cursor += relayPkLen
        }
        out.replaceSubrange(cursor..<(cursor + sigLen), with: signature)
        return out
    }

    private static func u32(_ value: Int) -> Data {
        var v = UInt32(bitPattern: Int32(truncatingIfNeeded: value)).bigEndian
        return Data(bytes: &v, count: 4)
    }

    private func readU32(_ raw: Data, _ offset: Int) -> Int {
        (Int(raw[offset]) << 24)
            | (Int(raw[offset + 1]) << 16)
            | (Int(raw[offset + 2]) << 8)
            | Int(raw[offset + 3])
    }
}
