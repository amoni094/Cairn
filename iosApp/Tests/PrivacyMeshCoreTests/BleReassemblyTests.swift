import XCTest
@testable import PrivacyMeshCore

final class BleReassemblyTests: XCTestCase {
    func testSingleFragmentReassembled() {
        let engine = BleReassembly()
        let payload = Data((0..<50).map { UInt8($0) })
        let frags = BleReassembly.fragment(payload, mtu: BleReassembly.defaultMtu, msgId: 1)
        XCTAssertEqual(frags.count, 1)
        XCTAssertEqual(engine.ingest(frags[0], from: Self.peer), payload)
    }

    func testMultiFragmentReassembled() {
        let engine = BleReassembly()
        let payload = Data((0..<448).map { UInt8($0 & 0xff) })
        let frags = BleReassembly.fragment(payload, mtu: 180, msgId: 7)
        XCTAssertEqual(frags.count, 3)
        var got: Data?
        for f in frags {
            if let p = engine.ingest(f, from: Self.peer) { got = p }
        }
        XCTAssertEqual(got, payload)
    }

    func testOutOfOrderFragments() {
        let engine = BleReassembly()
        let payload = Data((0..<448).map { UInt8($0 & 0xff) })
        let frags = BleReassembly.fragment(payload, mtu: 180, msgId: 3)
        XCTAssertEqual(frags.count, 3)
        XCTAssertNil(engine.ingest(frags[2], from: Self.peer))
        XCTAssertNil(engine.ingest(frags[0], from: Self.peer))
        XCTAssertEqual(engine.ingest(frags[1], from: Self.peer), payload)
    }

    func testStaleInterleaveRejected() {
        let engine = BleReassembly()
        let a = Data(repeating: 0x11, count: 448)
        let b = Data(repeating: 0x22, count: 448)
        let fa = BleReassembly.fragment(a, mtu: 180, msgId: 1)
        let fb = BleReassembly.fragment(b, mtu: 180, msgId: 2)
        XCTAssertNil(engine.ingest(fa[0], from: Self.peer))
        XCTAssertNil(engine.ingest(fb[0], from: Self.peer))
        XCTAssertNil(engine.ingest(fa[1], from: Self.peer))
        XCTAssertNil(engine.ingest(fb[1], from: Self.peer))
        XCTAssertEqual(engine.ingest(fa[2], from: Self.peer), a)
        XCTAssertEqual(engine.ingest(fb[2], from: Self.peer), b)
    }

    func testCapEviction() {
        let engine = BleReassembly()
        let payload = Data(repeating: 0xAB, count: 448)
        var firstFrags: [Data] = []
        for msg in UInt16(1)...5 {
            let frags = BleReassembly.fragment(payload, mtu: 180, msgId: msg)
            XCTAssertNil(engine.ingest(frags[0], from: Self.peer), "partial msg \(msg)")
            if msg == 1 { firstFrags = frags }
        }
        XCTAssertEqual(engine.inflightCount(for: Self.peer), BleReassembly.maxInflightPerPeer)
        XCTAssertFalse(engine.hasSlot(peer: Self.peer, msgId: 1), "oldest evicted on 5th")
        XCTAssertTrue(engine.hasSlot(peer: Self.peer, msgId: 5))
        XCTAssertNil(engine.ingest(firstFrags[1], from: Self.peer))
        XCTAssertNil(engine.ingest(firstFrags[2], from: Self.peer))
    }

    func testTimeoutDiscards() {
        let engine = BleReassembly()
        var t: TimeInterval = 1_000
        engine.now = { t }
        let payload = Data(repeating: 0xCD, count: 448)
        let frags = BleReassembly.fragment(payload, mtu: 180, msgId: 9)
        XCTAssertEqual(frags.count, 3)
        XCTAssertNil(engine.ingest(frags[0], from: Self.peer))
        XCTAssertTrue(engine.hasSlot(peer: Self.peer, msgId: 9))
        t += BleReassembly.reassemblyTimeout + 0.1
        engine.expireStale()
        XCTAssertFalse(engine.hasSlot(peer: Self.peer, msgId: 9))
        XCTAssertNil(engine.ingest(frags[1], from: Self.peer), "late fragment starts a new incomplete slot")
        XCTAssertNil(engine.ingest(frags[2], from: Self.peer))
    }

    func testLengthMismatchDropped() {
        let engine = BleReassembly()
        let payload = Data((0..<448).map { UInt8($0 & 0xff) })
        var frags = BleReassembly.fragment(payload, mtu: 180, msgId: 4)
        for i in frags.indices {
            frags[i][3] = 0x01
            frags[i][4] = 0x00 // total = 256, not 448
        }
        var got: Data?
        for f in frags {
            if let p = engine.ingest(f, from: Self.peer) { got = p }
        }
        XCTAssertNil(got, "corrupt total must not deliver")
    }

    private static let peer = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
}
