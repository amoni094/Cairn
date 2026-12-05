import XCTest
@testable import PrivacyMeshCore

final class SphinxLayerTests: XCTestCase {
    func testWrapPeelRoundTrip() {
        let (hops, privs) = Self.threeHops()
        // destCoveredLen (168) is the hard inner cap; 200-byte inner is rejected.
        let payload = Data((0..<SphinxLayer.destCoveredLen).map { UInt8($0 & 0xff) })
        XCTAssertNil(SphinxLayer.wrap(payload: Data(count: 200), path: hops))
        guard let wire = SphinxLayer.wrap(payload: payload, path: hops) else {
            return XCTFail("wrap failed")
        }
        XCTAssertEqual(wire.count, 448)
        var pkt = wire
        for i in 0..<3 {
            guard let peeled = SphinxLayer.peel(packet: pkt, privateKey: privs[i]) else {
                return XCTFail("peel hop \(i)")
            }
            if i < 2 {
                pkt = SphinxLayer.encode(peeled.packet)
            } else {
                XCTAssertEqual(peeled.inner.prefix(payload.count), payload)
            }
        }
    }

    func testWireLenIs448() {
        let (hops, _) = Self.threeHops()
        guard let wire = SphinxLayer.wrap(payload: Data("x".utf8), path: hops) else {
            return XCTFail("wrap failed")
        }
        XCTAssertEqual(wire.count, 448)
        XCTAssertEqual(wire.count, SphinxLayer.wireLen)
    }

    func testLowOrderPointRejected() {
        let (hops, _) = Self.threeHops()
        var bad = hops
        bad[1].publicKey = Data(count: 32) // identity / low-order
        XCTAssertNil(SphinxLayer.wrap(payload: Data("x".utf8), path: bad))
        var one = Data(count: 32)
        one[0] = 1
        bad[1].publicKey = one
        XCTAssertNil(SphinxLayer.wrap(payload: Data("x".utf8), path: bad))
    }

    func testReplayTagExtracted() {
        let (hops, privs) = Self.threeHops()
        guard let wire = SphinxLayer.wrap(payload: Data("tag".utf8), path: hops) else {
            return XCTFail("wrap failed")
        }
        guard let a = SphinxLayer.peel(packet: wire, privateKey: privs[0]),
              let b = SphinxLayer.peel(packet: wire, privateKey: privs[0]) else {
            return XCTFail("peel")
        }
        XCTAssertEqual(a.replayTag.count, 32)
        XCTAssertEqual(b.replayTag.count, 32)
        XCTAssertEqual(a.replayTag, b.replayTag)
        XCTAssertFalse(a.replayTag.allSatisfy { $0 == 0 })
    }

    func testRelayHopIntegrity() {
        let (hops, privs) = Self.threeHops()
        guard let wire = SphinxLayer.wrap(payload: Data("x".utf8), path: hops) else {
            return XCTFail("wrap failed")
        }
        guard let hop0 = SphinxLayer.peel(packet: wire, privateKey: privs[0]) else {
            return XCTFail("hop0")
        }
        var next = SphinxLayer.encode(hop0.packet)
        let payloadOff = SphinxLayer.alphaLen + SphinxLayer.betaLen + SphinxLayer.gammaLen
        next[payloadOff] ^= 0xFF
        XCTAssertNil(SphinxLayer.peel(packet: next, privateKey: privs[1]))
    }

    func testCoverMagicDropped() {
        let (hops, privs) = Self.threeHops()
        var inner = Data(count: 32)
        inner[0] = MeshTunnelFrame.cover0
        inner[1] = MeshTunnelFrame.cover1
        XCTAssertTrue(MeshTunnelFrame.isCover(inner))
        guard let wire = SphinxLayer.wrap(payload: inner, path: hops) else {
            return XCTFail("wrap failed")
        }
        var pkt = wire
        var last: SphinxLayer.PeelResult?
        for i in 0..<3 {
            guard let peeled = SphinxLayer.peel(packet: pkt, privateKey: privs[i]) else {
                return XCTFail("peel hop \(i)")
            }
            last = peeled
            if i < 2 { pkt = SphinxLayer.encode(peeled.packet) }
        }
        XCTAssertTrue(MeshTunnelFrame.isCover(last!.inner))
    }

    func testNextPayloadTagInHopRecord() {
        let (hops, privs) = Self.threeHops()
        guard let wire = SphinxLayer.wrap(payload: Data("n".utf8), path: hops) else {
            return XCTFail("wrap failed")
        }
        guard let hop0 = SphinxLayer.peel(packet: wire, privateKey: privs[0]) else {
            return XCTFail("hop0")
        }
        XCTAssertEqual(hop0.payloadTag.count, SphinxLayer.payloadTagLen)
        XCTAssertEqual(
            hop0.payloadTag,
            hop0.packet.payload.suffix(SphinxLayer.payloadTagLen)
        )
        let forwarded = SphinxLayer.encode(hop0.packet)
        guard let hop1 = SphinxLayer.peel(packet: forwarded, privateKey: privs[1]) else {
            return XCTFail("hop1 should verify hop0.nextPayloadTag")
        }
        XCTAssertEqual(hop1.payloadTag.count, SphinxLayer.payloadTagLen)
    }

    private static func threeHops() -> ([SphinxLayer.MixHop], [Data]) {
        var hops: [SphinxLayer.MixHop] = []
        var privs: [Data] = []
        for i in 0..<3 {
            let priv = Curve25519Helper.generatePrivate()
            hops.append(SphinxLayer.MixHop(
                publicKey: Curve25519Helper.publicFromPrivate(priv),
                destinationHash: Data(repeating: UInt8(i + 1), count: 16),
                delayBucket: i
            ))
            privs.append(priv)
        }
        return (hops, privs)
    }
}
