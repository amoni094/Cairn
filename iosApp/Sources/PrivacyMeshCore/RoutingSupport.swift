import CryptoKit
import Foundation
import Security

enum RoutingProfile: String, CaseIterable, Identifiable {
    case balanced = "BALANCED"
    case maxPrivacy = "MAX_PRIVACY"
    case internetDownRelay = "INTERNET_DOWN_RELAY"
    case sos = "SOS"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .balanced: return "Balanced"
        case .maxPrivacy: return "Max Privacy"
        case .internetDownRelay: return "Internet-down relay"
        case .sos: return "SOS"
        }
    }

    var usesSphinx: Bool { self == .maxPrivacy }
    /// Mean Poisson interval for cover traffic in ms. 0 = no cover (SOS).
    var coverIntervalMs: Int {
        switch self {
        case .sos: return 0
        case .internetDownRelay: return 10_000
        case .balanced: return 5_000
        case .maxPrivacy: return 2_000
        }
    }
    var usesCoverTraffic: Bool { coverIntervalMs > 0 }
    func effectiveCoverIntervalMs(batterySaverMode: Bool) -> Int {
        batterySaverMode ? coverIntervalMs * 2 : coverIntervalMs
    }
    var mixHops: Int? { self == .maxPrivacy ? 3 : nil }
    var loopixMu: Double { self == .maxPrivacy ? 0.2 : 0.0 }

    /// MAX_PRIVACY MTU = DEST_COVERED_LEN (172) - MeshTunnelFrame.headerSize (8) = 164
    var tunMtu: Int { self == .maxPrivacy ? 164 : 1500 }

    func sampleDelayBucket() -> Int {
        if loopixMu <= 0 { return 0 }
        let meanMs = (1.0 / loopixMu) * 1000.0
        let u = max(Double.random(in: 0..<1), 1e-9)
        let sampleMs = -meanMs * log(u)
        return min(255, max(0, Int(sampleMs / 500.0)))
    }

    func delayMsForBucket(_ bucket: Int) -> Int64 {
        if bucket <= 0 { return 0 }
        return min(Int64(bucket) * 500, 30_000)
    }
}

enum MeshTunnelFrame {
    static let magic: UInt16 = 0xC0DE
    static let magicBytes = 2
    static let sessionIdBytes = 4
    static let lengthBytes = 2
    static let headerSize = magicBytes + sessionIdBytes + lengthBytes
    static let magic0: UInt8 = 0xC0
    static let magic1: UInt8 = 0xDE
    static let cover0: UInt8 = 0xDE
    static let cover1: UInt8 = 0xAD

    static func encode(sessionId: UInt32, payload: Data) -> Data? {
        if payload.count > 0xFFFF { return nil }
        var out = Data(count: headerSize + payload.count)
        out[0] = magic0
        out[1] = magic1
        out[2] = UInt8((sessionId >> 24) & 0xff)
        out[3] = UInt8((sessionId >> 16) & 0xff)
        out[4] = UInt8((sessionId >> 8) & 0xff)
        out[5] = UInt8(sessionId & 0xff)
        let len = payload.count
        out[6] = UInt8((len >> 8) & 0xff)
        out[7] = UInt8(len & 0xff)
        if !payload.isEmpty {
            out.replaceSubrange(headerSize..<(headerSize + payload.count), with: payload)
        }
        return out
    }

    static func decode(_ raw: Data) -> (sessionId: UInt32, payload: Data)? {
        guard raw.count >= headerSize else { return nil }
        guard raw[0] == magic0 && raw[1] == magic1 else { return nil }
        let id = (UInt32(raw[2]) << 24) | (UInt32(raw[3]) << 16) | (UInt32(raw[4]) << 8) | UInt32(raw[5])
        let len = (Int(raw[6]) << 8) | Int(raw[7])
        guard raw.count >= headerSize + len else { return nil }
        return (id, raw.subdata(in: headerSize..<(headerSize + len)))
    }

    static func isCover(_ payload: Data) -> Bool {
        payload.count >= 2 && payload[0] == cover0 && payload[1] == cover1
    }

    static func isTunnel(_ payload: Data) -> Bool {
        payload.count >= magicBytes && payload[0] == magic0 && payload[1] == magic1
    }
}

struct PeerInfo: Hashable {
    var meshId: Data
    var mixPublicKey: Data
    var isMixCapable: Bool
    var lastSeen: Date
    var isRf: Bool

    func hash(into hasher: inout Hasher) {
        hasher.combine(meshId)
    }

    static func == (lhs: PeerInfo, rhs: PeerInfo) -> Bool {
        lhs.meshId == rhs.meshId
    }
}

final class MixCapableTracker {
    private let lock = NSLock()
    private var peers: [Data: PeerInfo] = [:]

    func upsert(_ peer: PeerInfo) {
        lock.lock(); defer { lock.unlock() }
        peers[peer.meshId] = peer
    }

    func mixSet() -> [PeerInfo] {
        lock.lock(); defer { lock.unlock() }
        return peers.values.filter { $0.isMixCapable }
    }

    func all() -> [PeerInfo] {
        lock.lock(); defer { lock.unlock() }
        return Array(peers.values)
    }

    func randomMix() -> PeerInfo? {
        mixSet().randomElement()
    }
}

enum PathSelector {
    /// Peers above this loop-probe fail rate are excluded from selection.
    static let maxLoopFailRate = 0.8

    /// MAX_PRIVACY requires 3 distinct mix nodes. If unavailable, frames are dropped rather than leaked in cleartext.
    static func select(
        mixes: [PeerInfo],
        profile: RoutingProfile,
        count: Int = SphinxLayer.hops,
        failRate: ((Data) -> Double)? = nil
    ) -> [PeerInfo]? {
        var seen = Set<Data>()
        var unique: [PeerInfo] = []
        unique.reserveCapacity(mixes.count)
        for peer in mixes where seen.insert(peer.meshId).inserted {
            if let failRate, failRate(peer.meshId) > maxLoopFailRate { continue }
            unique.append(peer)
        }
        let shuffled = unique.shuffled()
        if profile == .maxPrivacy {
            guard shuffled.count >= count else { return nil }
            return Array(shuffled.prefix(count))
        }
        if shuffled.count >= count { return Array(shuffled.prefix(count)) }
        if shuffled.isEmpty { return nil }
        return (0..<count).map { shuffled[$0 % shuffled.count] }
    }
}

enum IdentityStore {
    static let seedKey = "privacymesh.identity.seed"

    static func loadOrCreateSeed() -> Data {
        if let existing = Keychain.get(seedKey), existing.count == 32 { return existing }
        var seed = Data(count: 32)
        seed.withUnsafeMutableBytes { buf in
            _ = SecRandomCopyBytes(kSecRandomDefault, 32, buf.baseAddress!)
        }
        Keychain.set(seedKey, seed)
        return seed
    }

    /// Identity rotation breaks linkability to past announces but does not unlink
    /// old announces already recorded by passive observers.
    static func rotateIdentity() {
        Keychain.delete(seedKey)
    }

    /// SHA-512(seed)[0:32] then RFC clamp — matches IdentityDerivation.x25519Private.
    static func x25519Private(fromSeed seed: Data) -> Data {
        let hashed = SHA512.hash(data: seed)
        var raw = Data(hashed.prefix(32))
        Curve25519Helper.clampScalar(&raw)
        return raw
    }
}

enum Keychain {
    static func get(_ key: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        guard status == errSecSuccess else { return nil }
        return out as? Data
    }

    static func set(_ key: String, _ value: Data) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = value
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    static func delete(_ key: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
