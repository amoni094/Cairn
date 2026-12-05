import XCTest
@testable import PrivacyMeshCore

final class ReplayCacheTests: XCTestCase {
    func testFirstSeenAccepted() {
        let cache = ReplayCache(dbURL: nil)
        let tag = Self.tag(1)
        // checkAndRemember: false = new (accept / not a replay).
        XCTAssertFalse(cache.checkAndRemember(tag))
        XCTAssertTrue(cache.seen(tag))
    }

    func testReplayRejected() {
        let cache = ReplayCache(dbURL: nil)
        let tag = Self.tag(2)
        XCTAssertFalse(cache.checkAndRemember(tag))
        XCTAssertTrue(cache.checkAndRemember(tag))
        XCTAssertTrue(cache.seen(tag))
    }

    func testDifferentTagsAccepted() {
        let cache = ReplayCache(dbURL: nil)
        XCTAssertFalse(cache.checkAndRemember(Self.tag(3)))
        XCTAssertFalse(cache.checkAndRemember(Self.tag(4)))
        XCTAssertTrue(cache.seen(Self.tag(3)))
        XCTAssertTrue(cache.seen(Self.tag(4)))
    }

    func testWarmup() {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(ReplayCache.dbFileName)
        let tag = Self.tag(5)
        do {
            let cache = ReplayCache(dbURL: url)
            cache.warmup()
            XCTAssertFalse(cache.checkAndRemember(tag))
        }
        let restored = ReplayCache(dbURL: url)
        restored.warmup()
        XCTAssertTrue(restored.seen(tag))
        XCTAssertTrue(restored.checkAndRemember(tag))
        try? FileManager.default.removeItem(at: dir)
    }

    func testEvictionRebuildBloom() {
        let cache = ReplayCache(dbURL: nil)
        let first = Self.tag(0)
        XCTAssertFalse(cache.checkAndRemember(first))
        for i in 1...400_000 {
            _ = cache.checkAndRemember(Self.tag(i))
        }
        // At 400k, oldest half is dropped and bloom rebuilt from survivors.
        XCTAssertFalse(cache.seen(first), "evicted first tag is not in rebuilt set")
        XCTAssertTrue(cache.seen(Self.tag(400_000)), "newest tag survives eviction")
        XCTAssertFalse(cache.checkAndRemember(first), "evicted tag can be accepted again")
    }

    private static func tag(_ i: Int) -> Data {
        var d = Data(count: 32)
        d[0] = UInt8(i & 0xff)
        d[1] = UInt8((i >> 8) & 0xff)
        d[2] = UInt8((i >> 16) & 0xff)
        d[3] = UInt8((i >> 24) & 0xff)
        return d
    }
}
