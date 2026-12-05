import Foundation

/// GATT WRITE_WITHOUT_RESPONSE reassembly for 448-byte Sphinx packets.
/// Fragment header: 1 magic 0xF1 + 2-byte BE msgId + 2-byte BE total + 2-byte BE offset + payload.
/// Testable without CoreBluetooth; `BleBearer` delegates here.
final class BleReassembly {
    static let fragMagic: UInt8 = 0xF1
    static let fragHeader = 7
    static let maxPacket = 4096
    static let maxInflightPerPeer = 4
    static let reassemblyTimeout: TimeInterval = 5
    static let defaultMtu = 180

    private struct Key: Hashable {
        let peer: UUID
        let msgId: UInt16
    }

    private struct Slot {
        let expected: Int
        var buf: Data
        var received: Int
        let createdAt: TimeInterval
    }

    /// Injectable clock for timeout tests. Production uses wall time.
    var now: () -> TimeInterval = { Date().timeIntervalSince1970 }
    /// When false, idle discard is only via `expireStale()` (XCTest fake clock).
    var usesWallTimeout = false

    private var slots: [Key: Slot] = [:]
    private var inflightOrder: [UUID: [UInt16]] = [:]

    static func fragment(_ packet: Data, mtu: Int, msgId: UInt16) -> [Data] {
        let payload = max(1, mtu - fragHeader)
        var out: [Data] = []
        var offset = 0
        while offset < packet.count {
            let n = min(payload, packet.count - offset)
            var chunk = Data(count: fragHeader + n)
            chunk[0] = fragMagic
            chunk[1] = UInt8((msgId >> 8) & 0xff)
            chunk[2] = UInt8(msgId & 0xff)
            let total = packet.count
            chunk[3] = UInt8((total >> 8) & 0xff)
            chunk[4] = UInt8(total & 0xff)
            chunk[5] = UInt8((offset >> 8) & 0xff)
            chunk[6] = UInt8(offset & 0xff)
            chunk.replaceSubrange(fragHeader..<(fragHeader + n), with: packet.subdata(in: offset..<(offset + n)))
            out.append(chunk)
            offset += n
        }
        return out
    }

    /// Returns a completed payload, or nil if still assembling / dropped.
    @discardableResult
    func ingest(_ data: Data, from peer: UUID) -> Data? {
        expireStale()
        guard data.count >= Self.fragHeader, data[0] == Self.fragMagic else {
            if data.count == SphinxLayer.wireLen { return data }
            return nil
        }
        let msgId = (UInt16(data[1]) << 8) | UInt16(data[2])
        let total = (Int(data[3]) << 8) | Int(data[4])
        let offset = (Int(data[5]) << 8) | Int(data[6])
        let piece = data.dropFirst(Self.fragHeader)
        guard total > 0, total <= Self.maxPacket, offset + piece.count <= total else { return nil }

        let key = Key(peer: peer, msgId: msgId)
        if slots[key] == nil {
            var order = inflightOrder[peer] ?? []
            while order.count >= Self.maxInflightPerPeer {
                let oldest = order.removeFirst()
                discard(Key(peer: peer, msgId: oldest))
            }
            slots[key] = Slot(
                expected: total,
                buf: Data(count: total),
                received: 0,
                createdAt: now()
            )
            order.append(msgId)
            inflightOrder[peer] = order
        }
        guard var slot = slots[key], slot.expected == total, offset + piece.count <= slot.expected else {
            return nil
        }
        slot.buf.replaceSubrange(offset..<(offset + piece.count), with: piece)
        slot.received += piece.count
        slots[key] = slot
        if slot.received >= slot.expected {
            let assembled = slot.buf
            let expected = slot.expected
            discard(key)
            guard assembled.count == expected else { return nil }
            return assembled
        }
        return nil
    }

    func expireStale() {
        let t = now()
        let expired = slots.compactMap { key, slot -> Key? in
            t - slot.createdAt > Self.reassemblyTimeout ? key : nil
        }
        expired.forEach { discard($0) }
    }

    func discardAll() {
        slots.removeAll()
        inflightOrder.removeAll()
    }

    func discardPeer(_ peer: UUID) {
        let ids = inflightOrder[peer] ?? []
        for msgId in ids {
            discard(Key(peer: peer, msgId: msgId))
        }
    }

    func hasSlot(peer: UUID, msgId: UInt16) -> Bool {
        slots[Key(peer: peer, msgId: msgId)] != nil
    }

    func inflightCount(for peer: UUID) -> Int {
        inflightOrder[peer]?.count ?? 0
    }

    private func discard(_ key: Key) {
        slots.removeValue(forKey: key)
        if var order = inflightOrder[key.peer] {
            order.removeAll { $0 == key.msgId }
            if order.isEmpty {
                inflightOrder.removeValue(forKey: key.peer)
            } else {
                inflightOrder[key.peer] = order
            }
        }
    }
}
