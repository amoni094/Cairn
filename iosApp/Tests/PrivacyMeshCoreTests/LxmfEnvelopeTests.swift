import XCTest
@testable import PrivacyMeshCore

final class LxmfEnvelopeTests: XCTestCase {
    func testSealOpenRoundTrip() {
        let priv = Curve25519Helper.generatePrivate()
        let pub = Curve25519Helper.publicFromPrivate(priv)
        let plain = Data("hello lxmf v2".utf8)
        guard let env = LxmfEnvelope.sealV2(recipientPublic: pub, plaintext: plain) else {
            return XCTFail("seal")
        }
        XCTAssertEqual(LxmfEnvelope.openV2(recipientPrivate: priv, envelope: env), plain)
        let wire = LxmfEnvelope.encode(env)
        guard let decoded = LxmfEnvelope.decode(wire) else { return XCTFail("decode") }
        XCTAssertEqual(LxmfEnvelope.open(recipientPrivate: priv, envelope: decoded), plain)
    }

    func testVersionByte() {
        let priv = Curve25519Helper.generatePrivate()
        let pub = Curve25519Helper.publicFromPrivate(priv)
        guard let env = LxmfEnvelope.sealV2(recipientPublic: pub, plaintext: Data([1])) else {
            return XCTFail("seal")
        }
        let wire = LxmfEnvelope.encode(env)
        XCTAssertEqual(wire[0], 0xA2)
        XCTAssertEqual(wire[0], LxmfEnvelope.versionV2)
    }

    func testBucketedLength() {
        let priv = Curve25519Helper.generatePrivate()
        let pub = Curve25519Helper.publicFromPrivate(priv)
        // pad = 1-byte length prefix + plaintext, then next of {32,64,96}.
        // 1→32, 32→64 (33 needed), 33→64, 64→96, 65→96, 95→96; 96 exceeds maxBucket.
        let cases: [(Int, Int)] = [
            (1, 32), (32, 64), (33, 64), (64, 96), (65, 96), (95, 96),
        ]
        for (n, bucket) in cases {
            let plain = Data((0..<n).map { UInt8($0 & 0xff) })
            guard let env = LxmfEnvelope.sealV2(recipientPublic: pub, plaintext: plain) else {
                return XCTFail("seal n=\(n)")
            }
            let padded = env.ciphertext.count - LxmfEnvelope.ephLen - LxmfEnvelope.gcmTagLen
            XCTAssertEqual(padded, bucket, "n=\(n)")
            XCTAssertEqual(LxmfEnvelope.openV2(recipientPrivate: priv, envelope: env), plain)
        }
        XCTAssertNil(LxmfEnvelope.sealV2(recipientPublic: pub, plaintext: Data(count: 96)))
    }

    func testWrongKeyFails() {
        let priv = Curve25519Helper.generatePrivate()
        let pub = Curve25519Helper.publicFromPrivate(priv)
        let other = Curve25519Helper.generatePrivate()
        guard let env = LxmfEnvelope.sealV2(recipientPublic: pub, plaintext: Data("secret".utf8)) else {
            return XCTFail("seal")
        }
        XCTAssertNil(LxmfEnvelope.openV2(recipientPrivate: other, envelope: env))
    }

    func testEphemeralKeyRotates() {
        let priv = Curve25519Helper.generatePrivate()
        let pub = Curve25519Helper.publicFromPrivate(priv)
        let plain = Data("same".utf8)
        guard let a = LxmfEnvelope.sealV2(recipientPublic: pub, plaintext: plain),
              let b = LxmfEnvelope.sealV2(recipientPublic: pub, plaintext: plain) else {
            return XCTFail("seal")
        }
        XCTAssertNotEqual(LxmfEnvelope.encode(a), LxmfEnvelope.encode(b))
        XCTAssertNotEqual(a.ciphertext.prefix(32), b.ciphertext.prefix(32))
        XCTAssertEqual(LxmfEnvelope.openV2(recipientPrivate: priv, envelope: a), plain)
        XCTAssertEqual(LxmfEnvelope.openV2(recipientPrivate: priv, envelope: b), plain)
    }
}
