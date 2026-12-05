import CryptoKit
import XCTest
@testable import PrivacyMeshCore

final class AnnounceHandlerTests: XCTestCase {
    func testValidAnnounceAccepted() {
        let (raw, signPk, mixPub) = Self.signedAnnounce()
        let handler = AnnounceHandler()
        guard let peer = handler.parse(raw) else { return XCTFail("parse") }
        let expected = Curve25519Helper.meshId(ed25519Public: signPk)
        XCTAssertEqual(peer.meshId, expected)
        XCTAssertEqual(peer.meshId.count, 16)
        XCTAssertTrue(peer.signatureValid)
        XCTAssertEqual(peer.mixPublicKey, mixPub)
        XCTAssertTrue(peer.isMixCapable)
    }

    func testInvalidSignatureRejected() {
        var raw = Self.signedAnnounce().raw
        raw[AnnounceHandler.meshIdLen] ^= 0xFF
        XCTAssertNil(AnnounceHandler().parse(raw))
    }

    func testMeshIdDerivation() {
        let sk = Curve25519.Signing.PrivateKey()
        let signPk = sk.publicKey.rawRepresentation
        let meshId = Curve25519Helper.meshId(ed25519Public: signPk)
        XCTAssertEqual(meshId, Data(SHA256.hash(data: signPk).prefix(16)))
        let (raw, _, _) = Self.signedAnnounce(sk: sk)
        let peer = AnnounceHandler().parse(raw)
        XCTAssertEqual(peer?.meshId, meshId)
    }

    func testTofuPinned() {
        let sk = Curve25519.Signing.PrivateKey()
        let signPk = sk.publicKey.rawRepresentation
        let (raw, _, _) = Self.signedAnnounce(sk: sk)
        let handler = AnnounceHandler()
        XCTAssertNotNil(handler.parse(raw))
        let pin = handler.pinnedX25519(meshId: Curve25519Helper.meshId(ed25519Public: signPk))
        XCTAssertEqual(pin, Curve25519Helper.ed25519PkToX25519Pk(signPk))

        XCTAssertNotNil(handler.parse(raw), "same identity re-announce ok")
        XCTAssertEqual(
            handler.pinnedX25519(meshId: Curve25519Helper.meshId(ed25519Public: signPk)),
            pin
        )

        let attacker = Curve25519.Signing.PrivateKey()
        let victimMesh = Curve25519Helper.meshId(ed25519Public: signPk)
        let mix = Curve25519Helper.publicFromPrivate(Curve25519Helper.generatePrivate())
        let forged = AnnounceHandler.buildSigned(
            meshId: victimMesh,
            mixPublicKey: mix,
            flags: 0x01,
            epochDay: AnnounceHandler.epochDay(),
            signPublicKey: attacker.publicKey.rawRepresentation,
            jurisdiction: Data("US".utf8),
            relayPublicKey: nil,
            signingKey: attacker
        )
        XCTAssertNil(handler.parse(forged), "same meshId with different signPk rejected")
        XCTAssertEqual(
            handler.pinnedX25519(meshId: victimMesh),
            pin,
            "TOFU pin unchanged"
        )
    }

    private static func signedAnnounce(
        sk: Curve25519.Signing.PrivateKey = Curve25519.Signing.PrivateKey()
    ) -> (raw: Data, signPk: Data, mixPub: Data) {
        let signPk = sk.publicKey.rawRepresentation
        let meshId = Curve25519Helper.meshId(ed25519Public: signPk)
        let mixPub = Curve25519Helper.publicFromPrivate(Curve25519Helper.generatePrivate())
        let raw = AnnounceHandler.buildSigned(
            meshId: meshId,
            mixPublicKey: mixPub,
            flags: 0x01,
            epochDay: AnnounceHandler.epochDay(),
            signPublicKey: signPk,
            jurisdiction: Data("US".utf8),
            relayPublicKey: nil,
            signingKey: sk
        )
        return (raw, signPk, mixPub)
    }
}
