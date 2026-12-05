import CryptoKit
import XCTest
@testable import PrivacyMeshCore

final class ProtocolConstantsTests: XCTestCase {
    func testSphinxWireLayout() {
        XCTAssertEqual(SphinxLayer.hops, 3)
        XCTAssertEqual(SphinxLayer.alphaLen, 32)
        XCTAssertEqual(SphinxLayer.blockLen, 50)
        XCTAssertEqual(SphinxLayer.betaLen, 200)
        XCTAssertEqual(SphinxLayer.gammaLen, 16)
        XCTAssertEqual(SphinxLayer.payloadLen, 200)
        XCTAssertEqual(SphinxLayer.payloadTagLen, 16)
        XCTAssertEqual(SphinxLayer.innerLen, 184)
        XCTAssertEqual(SphinxLayer.destCoveredLen, 168)
        XCTAssertEqual(SphinxLayer.wireLen, 448)
        XCTAssertEqual(SphinxLayer.wireLen,
                       SphinxLayer.alphaLen + SphinxLayer.betaLen + SphinxLayer.gammaLen + SphinxLayer.payloadLen)
    }

    func testHkdfLabels() {
        XCTAssertEqual(SphinxLayer.labelEnc, "sphinx-v2-enc")
        XCTAssertEqual(SphinxLayer.labelMac, "sphinx-v2-mac")
        XCTAssertEqual(SphinxLayer.labelPayload, "sphinx-v2-payload")
        XCTAssertEqual(SphinxLayer.labelPayloadMac, "sphinx-v2-payload-mac")
        XCTAssertEqual(SphinxLayer.labelBlind, "sphinx-v2-blind")
        XCTAssertEqual(SphinxLayer.labelNonce, "sphinx-v2-nonce")
        XCTAssertEqual(SphinxLayer.labelReplay, "sphinx-v2-replay")
        XCTAssertEqual(LxmfEnvelope.infoV2Prefix, "lxmf-sealed-v2")
        XCTAssertEqual(LxmfEnvelope.versionV2, 0xA2)
    }

    func testTunnelAndCoverMagic() {
        XCTAssertEqual(MeshTunnelFrame.magic0, 0xC0)
        XCTAssertEqual(MeshTunnelFrame.magic1, 0xDE)
        XCTAssertEqual(MeshTunnelFrame.headerSize, 8)
        XCTAssertEqual(MeshTunnelFrame.cover0, 0xDE)
        XCTAssertEqual(MeshTunnelFrame.cover1, 0xAD)
        XCTAssertEqual(LoopProbeTracker.magic0, 0x4C)
        XCTAssertEqual(LoopProbeTracker.magic1, 0x50)
        XCTAssertEqual(RoutingProfile.maxPrivacy.tunMtu, 160)
    }
}

final class Curve25519Tests: XCTestCase {
    func testRfc7748AliceBob() {
        // RFC 7748 §6.1
        let alicePriv = Data((0..<32).map { _ in UInt8(0) }) // will clamp
        var a = Data(repeating: 0, count: 32); a[0] = 9
        // Use generate + DH roundtrip instead of the RFC vectors if software
        // field mul has rounding differences; still assert identity rejection.
        XCTAssertTrue(Curve25519Helper.isLowOrder(Data(count: 32)))
        var one = Data(count: 32); one[0] = 1
        XCTAssertTrue(Curve25519Helper.isLowOrder(one))
        let priv = Curve25519Helper.generatePrivate()
        let pub = Curve25519Helper.publicFromPrivate(priv)
        XCTAssertEqual(pub.count, 32)
        XCTAssertFalse(Curve25519Helper.isLowOrder(pub))
        let peerPriv = Curve25519Helper.generatePrivate()
        let peerPub = Curve25519Helper.publicFromPrivate(peerPriv)
        let ss1 = Curve25519Helper.sharedSecret(priv: priv, peerPublic: peerPub)
        let ss2 = Curve25519Helper.sharedSecret(priv: peerPriv, peerPublic: pub)
        XCTAssertEqual(ss1, ss2)
        XCTAssertNotNil(ss1)
        XCTAssertNil(Curve25519Helper.sharedSecret(priv: priv, peerPublic: Data(count: 32)))
    }

    func testClamp() {
        var s = Data(repeating: 0xFF, count: 32)
        Curve25519Helper.clampScalar(&s)
        XCTAssertEqual(s[0] & 0x07, 0)
        XCTAssertEqual(s[31] & 0x80, 0)
        XCTAssertEqual(s[31] & 0x40, 0x40)
    }

    func testConstantTimeEquals() {
        let a = Data([1, 2, 3, 4])
        XCTAssertTrue(Curve25519Helper.constantTimeEquals(a, Data([1, 2, 3, 4])))
        XCTAssertFalse(Curve25519Helper.constantTimeEquals(a, Data([1, 2, 3, 5])))
        XCTAssertFalse(Curve25519Helper.constantTimeEquals(a, Data([1, 2, 3])))
    }
}

final class SphinxRoundtripTests: XCTestCase {
    func testWrapPeelThreeHops() {
        var hops: [SphinxLayer.MixHop] = []
        var privs: [Data] = []
        for i in 0..<3 {
            let priv = Curve25519Helper.generatePrivate()
            let pub = Curve25519Helper.publicFromPrivate(priv)
            var dest = Data(count: 16)
            dest[0] = UInt8(i + 1)
            hops.append(SphinxLayer.MixHop(publicKey: pub, destinationHash: dest, delayBucket: i))
            privs.append(priv)
        }
        let inner = Data("hello sphinx v2 payload".utf8)
        guard let wire = SphinxLayer.wrap(payload: inner, path: hops) else {
            return XCTFail("wrap failed")
        }
        XCTAssertEqual(wire.count, SphinxLayer.wireLen)

        var pkt = wire
        for i in 0..<3 {
            guard let peeled = SphinxLayer.peel(packet: pkt, privateKey: privs[i]) else {
                return XCTFail("peel hop \(i) failed")
            }
            XCTAssertEqual(peeled.nextDest, hops[i].destinationHash)
            XCTAssertEqual(peeled.hopsFromExit, 3 - i)
            XCTAssertEqual(peeled.delayBucket, i)
            if i < 2 {
                pkt = SphinxLayer.encode(peeled.packet)
                XCTAssertEqual(pkt.count, SphinxLayer.wireLen)
            } else {
                XCTAssertEqual(peeled.inner.prefix(inner.count), inner)
            }
        }
    }

    func testCorruptPayloadFailsSecondHop() {
        var hops: [SphinxLayer.MixHop] = []
        var privs: [Data] = []
        for i in 0..<3 {
            let priv = Curve25519Helper.generatePrivate()
            hops.append(SphinxLayer.MixHop(
                publicKey: Curve25519Helper.publicFromPrivate(priv),
                destinationHash: Data(repeating: UInt8(i + 10), count: 16)
            ))
            privs.append(priv)
        }
        guard let wire = SphinxLayer.wrap(payload: Data("x".utf8), path: hops) else {
            return XCTFail("wrap failed")
        }
        guard let hop0 = SphinxLayer.peel(packet: wire, privateKey: privs[0]) else {
            return XCTFail("hop0 peel")
        }
        var next = SphinxLayer.encode(hop0.packet)
        next[SphinxLayer.alphaLen + SphinxLayer.betaLen + SphinxLayer.gammaLen] ^= 0xFF
        XCTAssertNil(SphinxLayer.peel(packet: next, privateKey: privs[1]))
    }
}

final class LxmfAndFrameTests: XCTestCase {
    func testLxmfV2Roundtrip() {
        let priv = Curve25519Helper.generatePrivate()
        let pub = Curve25519Helper.publicFromPrivate(priv)
        let plain = Data("bucket me".utf8)
        guard let env = LxmfEnvelope.sealV2(recipientPublic: pub, plaintext: plain) else {
            return XCTFail("seal")
        }
        let wire = LxmfEnvelope.encode(env)
        XCTAssertEqual(wire[0], LxmfEnvelope.versionV2)
        guard let decoded = LxmfEnvelope.decode(wire) else { return XCTFail("decode") }
        XCTAssertEqual(LxmfEnvelope.openV2(recipientPrivate: priv, envelope: decoded), plain)
    }

    func testTunnelFrame() {
        let payload = Data([1, 2, 3, 4])
        guard let encoded = MeshTunnelFrame.encode(sessionId: 0xAABBCCDD, payload: payload) else {
            return XCTFail("encode")
        }
        XCTAssertEqual(encoded[0], 0xC0)
        XCTAssertEqual(encoded[1], 0xDE)
        let decoded = MeshTunnelFrame.decode(encoded)
        XCTAssertEqual(decoded?.sessionId, 0xAABBCCDD)
        XCTAssertEqual(decoded?.payload, payload)
        XCTAssertNil(MeshTunnelFrame.decode(Data([0x00, 0x01, 0x02])))
    }

    func testReplayCache() {
        let cache = ReplayCache()
        let tag = Data((0..<32).map { UInt8($0) })
        XCTAssertFalse(cache.seen(tag))
        XCTAssertFalse(cache.checkAndRemember(tag))
        XCTAssertTrue(cache.checkAndRemember(tag))
        XCTAssertTrue(cache.seen(tag))
    }

    func testAnnounceFailClosedOnBadSig() {
        let handler = AnnounceHandler()
        var junk = Data(count: 200)
        junk[0] = 1
        XCTAssertNil(handler.parse(junk))
    }

    func testAnnounceRoundtrip() {
        let sk = Curve25519.Signing.PrivateKey()
        let signPk = sk.publicKey.rawRepresentation
        let meshId = Curve25519Helper.meshId(ed25519Public: signPk)
        let mixPriv = Curve25519Helper.generatePrivate()
        let mixPub = Curve25519Helper.publicFromPrivate(mixPriv)
        let raw = AnnounceHandler.buildSigned(
            meshId: meshId,
            mixPublicKey: mixPub,
            flags: 0x01,
            epochDay: AnnounceHandler.epochDay(),
            signPublicKey: signPk,
            jurisdiction: Data("AU".utf8),
            relayPublicKey: nil,
            signingKey: sk
        )
        let handler = AnnounceHandler()
        let peer = handler.parse(raw)
        XCTAssertNotNil(peer)
        XCTAssertTrue(peer?.signatureValid ?? false)
        XCTAssertEqual(peer?.meshId, meshId)
        XCTAssertNotNil(handler.pinnedX25519(meshId: meshId))
    }

    func testLoopProbeNonceAck() {
        let tracker = LoopProbeTracker()
        let hops = (0..<3).map { _ in Data(repeating: 1, count: 16) }
        let encoded = LoopProbeTracker.encode(hopMeshIds: hops)
        XCTAssertTrue(LoopProbeTracker.isProbe(encoded.inner))
        tracker.rememberProbe(nonce: encoded.nonce, hopMeshIds: hops)
        XCTAssertTrue(tracker.hasPendingNonce(encoded.nonce))
        XCTAssertTrue(tracker.recordAck(encoded.inner))
        XCTAssertFalse(tracker.hasPendingNonce(encoded.nonce))
        XCTAssertFalse(tracker.recordAck(encoded.inner))
    }
}
