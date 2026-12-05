import Foundation

/// Dual-HMAC Bloom + insertion-ordered LRU. Evicts oldest half at 400k, cap 500k.
final class ReplayCache {
    static let maxTags = 500_000
    static let evictThreshold = 400_000
    static let bloomBits = 1 << 16

    private let lock = NSLock()
    private var bloom: [Bool]
    private var tags: [Data] = []
    private var set: Set<Data> = []
    private let k1: Data
    private let k2: Data

    init() {
        bloom = [Bool](repeating: false, count: Self.bloomBits)
        k1 = HkdfHelper.derive(ikm: Data(repeating: 0x01, count: 32), info: "replay-bloom-k1", length: 32)
        k2 = HkdfHelper.derive(ikm: Data(repeating: 0x02, count: 32), info: "replay-bloom-k2", length: 32)
    }

    func seen(_ tag: Data, epoch: Int64 = 0) -> Bool {
        _ = epoch
        lock.lock(); defer { lock.unlock() }
        if !bloomMaybe(tag) { return false }
        return set.contains(tag)
    }

    /// Returns true if already recorded (drop). Records otherwise.
    func checkAndRemember(_ tag: Data, epoch: Int64 = 0) -> Bool {
        _ = epoch
        lock.lock(); defer { lock.unlock() }
        if bloomMaybe(tag) && set.contains(tag) { return true }
        record(tag)
        return false
    }

    func remember(_ tag: Data, epoch: Int64 = 0) {
        _ = epoch
        lock.lock(); defer { lock.unlock() }
        record(tag)
    }

    func wipe() {
        lock.lock(); defer { lock.unlock() }
        bloom = [Bool](repeating: false, count: Self.bloomBits)
        tags.removeAll()
        set.removeAll()
    }

    private func record(_ tag: Data) {
        bloomInsert(tag)
        if set.insert(tag).inserted {
            tags.append(tag)
            evictIfNeeded()
        }
    }

    private func evictIfNeeded() {
        if tags.count < Self.evictThreshold { return }
        let keep = max(Self.maxTags / 2, 1)
        let drop = max(tags.count - keep, 0)
        if drop <= 0 { return }
        let removed = tags.prefix(drop)
        tags.removeFirst(drop)
        for t in removed { set.remove(t) }
        rebuildBloom()
    }

    private func rebuildBloom() {
        bloom = [Bool](repeating: false, count: Self.bloomBits)
        for t in tags { bloomInsert(t) }
    }

    private func bloomMaybe(_ tag: Data) -> Bool {
        bloom[bloomBit1(tag)] && bloom[bloomBit2(tag)]
    }

    private func bloomInsert(_ tag: Data) {
        bloom[bloomBit1(tag)] = true
        bloom[bloomBit2(tag)] = true
    }

    private func bloomBit1(_ tag: Data) -> Int {
        let h = HkdfHelper.hmacSha256(key: k1, data: tag)
        return (Int(h[0]) | (Int(h[1]) << 8)) % Self.bloomBits
    }

    private func bloomBit2(_ tag: Data) -> Int {
        let h = HkdfHelper.hmacSha256(key: k2, data: tag)
        return (Int(h[0]) | (Int(h[1]) << 8)) % Self.bloomBits
    }
}
