import Foundation
import Security

/// Nonce-authenticated loop-probe ACKs. RTT and hop ids come from the local
/// pending record, never the payload.
final class LoopProbeTracker {
    static let cap = 100
    static let maxPending = 100
    static let defaultRttMs: Int64 = 50
    static let ackTimeoutMs: Int64 = 60_000
    static let intervalMs: Int64 = 60_000
    static let magic0: UInt8 = 0x4C
    static let magic1: UInt8 = 0x50
    static let nonceLen = 16
    static let nonceOffset = 2
    static let timestampOffset = nonceOffset + nonceLen
    static let headerLen = timestampOffset + 8

    struct ProbeRecord {
        var sentAtMs: Int64
        var hopMeshIds: [Data]
    }

    struct Sample {
        var peerId: Data
        var rttMs: Int64
        var failed: Bool
    }

    private let lock = NSLock()
    private var samples: [String: [Sample]] = [:]
    private var pending: [String: ProbeRecord] = [:]
    private var pendingOrder: [String] = []

    static func isProbe(_ payload: Data) -> Bool {
        payload.count >= headerLen && payload[0] == magic0 && payload[1] == magic1
    }

    func hasPendingNonce(_ nonce: Data) -> Bool {
        guard nonce.count == Self.nonceLen else { return false }
        lock.lock(); defer { lock.unlock() }
        return pending[hex(nonce)] != nil
    }

    func rememberProbe(nonce: Data, hopMeshIds: [Data], sentAtMs: Int64 = nowMs()) {
        guard nonce.count == Self.nonceLen else { return }
        let rec = ProbeRecord(sentAtMs: sentAtMs, hopMeshIds: hopMeshIds.map { Data($0) })
        var evicted: [ProbeRecord] = []
        lock.lock()
        let k = hex(nonce)
        pending[k] = rec
        pendingOrder.append(k)
        while pending.count > Self.maxPending {
            let eldest = pendingOrder.removeFirst()
            if let r = pending.removeValue(forKey: eldest) { evicted.append(r) }
        }
        lock.unlock()
        evicted.forEach { recordTimeout($0.hopMeshIds) }
    }

    @discardableResult
    func recordAck(_ payload: Data) -> Bool {
        guard Self.isProbe(payload) else { return false }
        let hopsEnd = Self.headerLen + SphinxLayer.hops * SphinxLayer.destLen
        guard payload.count >= hopsEnd else { return false }
        let nonce = payload.subdata(in: Self.nonceOffset..<(Self.nonceOffset + Self.nonceLen))
        lock.lock()
        let rec = pending.removeValue(forKey: hex(nonce))
        pendingOrder.removeAll { $0 == hex(nonce) }
        lock.unlock()
        guard let rec else { return false }
        let rtt = nowMs() - rec.sentAtMs
        if rtt < 0 || rtt > Self.ackTimeoutMs {
            recordTimeout(rec.hopMeshIds)
            return false
        }
        rec.hopMeshIds.forEach { id in
            record(Sample(peerId: id, rttMs: rtt, failed: false))
        }
        return true
    }

    func expireNonce(_ nonce: Data) {
        guard nonce.count == Self.nonceLen else { return }
        lock.lock()
        let rec = pending.removeValue(forKey: hex(nonce))
        pendingOrder.removeAll { $0 == hex(nonce) }
        lock.unlock()
        if let rec { recordTimeout(rec.hopMeshIds) }
    }

    func expireStale(now: Int64 = nowMs()) {
        var expired: [ProbeRecord] = []
        lock.lock()
        for (k, rec) in pending where now - rec.sentAtMs > Self.ackTimeoutMs {
            expired.append(rec)
            pending.removeValue(forKey: k)
            pendingOrder.removeAll { $0 == k }
        }
        lock.unlock()
        expired.forEach { recordTimeout($0.hopMeshIds) }
    }

    func recordTimeout(_ hopMeshIds: [Data]) {
        hopMeshIds.forEach { id in
            record(Sample(peerId: id, rttMs: 0, failed: true))
        }
    }

    func record(_ sample: Sample) {
        let key = hex(sample.peerId)
        lock.lock(); defer { lock.unlock() }
        var deque = samples[key] ?? []
        deque.append(sample)
        if deque.count > Self.cap { deque.removeFirst(deque.count - Self.cap) }
        samples[key] = deque
    }

    func hasSamplesFor(_ meshId: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return !(samples[hex(meshId)] ?? []).isEmpty
    }

    func failRate(_ peerId: Data) -> Double {
        lock.lock(); defer { lock.unlock() }
        let deque = samples[hex(peerId)] ?? []
        if deque.isEmpty { return 0 }
        return Double(deque.filter { $0.failed }.count) / Double(deque.count)
    }

    func rttP99Ms(_ peerId: Data) -> Int64 {
        lock.lock(); defer { lock.unlock() }
        let deque = samples[hex(peerId)] ?? []
        if deque.isEmpty { return Self.defaultRttMs }
        let sorted = deque.map { $0.rttMs }.sorted()
        let idx = Int(Double(sorted.count - 1) * 0.99)
        return sorted[min(max(idx, 0), sorted.count - 1)]
    }

    static func encode(hopMeshIds: [Data]) -> (inner: Data, nonce: Data) {
        var out = Data(count: headerLen + SphinxLayer.hops * SphinxLayer.destLen)
        out[0] = magic0
        out[1] = magic1
        var nonce = Data(count: nonceLen)
        nonce.withUnsafeMutableBytes { buf in
            _ = SecRandomCopyBytes(kSecRandomDefault, nonceLen, buf.baseAddress!)
        }
        out.replaceSubrange(nonceOffset..<(nonceOffset + nonceLen), with: nonce)
        writeLongBe(&out, timestampOffset, nowMs())
        for (i, id) in hopMeshIds.prefix(SphinxLayer.hops).enumerated() {
            let off = headerLen + i * SphinxLayer.destLen
            out.replaceSubrange(off..<(off + SphinxLayer.destLen), with: id.prefix(SphinxLayer.destLen))
        }
        return (out, nonce)
    }

    private func hex(_ id: Data) -> String {
        id.map { String(format: "%02x", $0) }.joined()
    }

    private static func writeLongBe(_ buf: inout Data, _ offset: Int, _ value: Int64) {
        var v = UInt64(bitPattern: value)
        for i in stride(from: 7, through: 0, by: -1) {
            buf[offset + i] = UInt8(v & 0xff)
            v >>= 8
        }
    }

    static func nowMs() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }
}
