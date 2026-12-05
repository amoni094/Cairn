import XCTest
@testable import PrivacyMeshCore

final class PathSelectorTests: XCTestCase {
    func testMaxPrivacyRequires3DistinctMixes() {
        let peers = [Self.peer(1), Self.peer(2)]
        XCTAssertNil(PathSelector.select(mixes: peers, profile: .maxPrivacy))
    }

    func testMaxPrivacyWith3Mixes() {
        let peers = [Self.peer(1), Self.peer(2), Self.peer(3)]
        guard let path = PathSelector.select(mixes: peers, profile: .maxPrivacy) else {
            return XCTFail("select")
        }
        XCTAssertEqual(path.count, 3)
        let ids = Set(path.map(\.meshId))
        XCTAssertEqual(ids.count, 3)
    }

    func testBalancedAllowsFewer() {
        let peers = [Self.peer(1)]
        guard let path = PathSelector.select(mixes: peers, profile: .balanced) else {
            return XCTFail("balanced with 1 peer should return a path")
        }
        XCTAssertFalse(path.isEmpty)
        XCTAssertEqual(Set(path.map(\.meshId)).count, 1)
    }

    func testFailRateFiltering() {
        let good = [Self.peer(1), Self.peer(2), Self.peer(3)]
        let bad = Self.peer(9)
        let rates: [Data: Double] = [
            good[0].meshId: 0.0,
            good[1].meshId: 0.1,
            good[2].meshId: 0.5,
            bad.meshId: 0.81,
        ]
        guard let path = PathSelector.select(
            mixes: good + [bad],
            profile: .maxPrivacy,
            failRate: { rates[$0] ?? 0 }
        ) else {
            return XCTFail("3 healthy mixes should suffice")
        }
        XCTAssertEqual(path.count, 3)
        XCTAssertFalse(path.contains(where: { $0.meshId == bad.meshId }))

        XCTAssertNil(PathSelector.select(
            mixes: [good[0], good[1], bad],
            profile: .maxPrivacy,
            failRate: { rates[$0] ?? 0 }
        ))
    }

    private static func peer(_ id: UInt8) -> PeerInfo {
        PeerInfo(
            meshId: Data(repeating: id, count: 16),
            mixPublicKey: Data(repeating: id, count: 32),
            isMixCapable: true,
            lastSeen: Date(),
            isRf: true
        )
    }
}
