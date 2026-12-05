import XCTest
@testable import PrivacyMeshCore

final class Curve25519HelperTests: XCTestCase {
    func testBirationalMapConsistency() {
        // RFC 8032 test 1 — same vector as IdentityX25519BirationalTest.kt
        let edPk = Self.hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        let expectedX = Self.hex("d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e")
        let seed = Self.hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        guard let fromPk = Curve25519Helper.ed25519PkToX25519Pk(edPk) else {
            return XCTFail("birational map")
        }
        XCTAssertEqual(fromPk, expectedX)
        let priv = IdentityStore.x25519Private(fromSeed: seed)
        let pub = Curve25519Helper.publicFromPrivate(priv)
        XCTAssertEqual(pub, expectedX)
    }

    func testClampScalar() {
        var s = Data(repeating: 0xFF, count: 32)
        Curve25519Helper.clampScalar(&s)
        XCTAssertEqual(s[0] & 0x07, 0, "bits 0,1,2 of byte 0 cleared")
        XCTAssertEqual(s[31] & 0x80, 0, "bit 7 of byte 31 cleared")
        XCTAssertEqual(s[31] & 0x40, 0x40, "bit 6 of byte 31 set")
        let out = Curve25519Helper.clampScalar(Data(repeating: 0x00, count: 32))
        XCTAssertEqual(out[31] & 0x40, 0x40)
    }

    func testLowOrderReject() {
        let priv = Curve25519Helper.generatePrivate()
        for (i, point) in Self.lowOrderPoints.enumerated() {
            XCTAssertTrue(Curve25519Helper.isLowOrder(point), "point \(i)")
            XCTAssertNil(Curve25519Helper.sharedSecret(priv: priv, peerPublic: point), "dh \(i)")
        }
        XCTAssertEqual(Self.lowOrderPoints.count, 7)
    }

    private static let lowOrderPoints: [Data] = {
        var one = Data(count: 32); one[0] = 1
        var p4 = Data(repeating: 0xFF, count: 32); p4[0] = 0xEC; p4[31] = 0x7F
        var p5 = Data(repeating: 0xFF, count: 32); p5[0] = 0xED; p5[31] = 0x7F
        var p6 = Data(repeating: 0xFF, count: 32); p6[0] = 0xEE; p6[31] = 0x7F
        return [
            Data(count: 32),
            one,
            Data([
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
                0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
                0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
                0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
            ]),
            Data([
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24,
                0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
                0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
                0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
            ]),
            p4, p5, p6,
        ]
    }()

    private static func hex(_ s: String) -> Data {
        var d = Data()
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            d.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return d
    }
}
