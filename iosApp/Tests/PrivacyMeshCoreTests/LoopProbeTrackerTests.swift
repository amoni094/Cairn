import XCTest
@testable import PrivacyMeshCore

final class LoopProbeTrackerTests: XCTestCase {
    func testNonceIsRandom() {
        let hops = Self.hops(seed: 1)
        let a = LoopProbeTracker.encode(hopMeshIds: hops)
        let b = LoopProbeTracker.encode(hopMeshIds: hops)
        XCTAssertNotEqual(a.nonce, b.nonce)
        XCTAssertEqual(a.nonce.count, LoopProbeTracker.nonceLen)
        XCTAssertTrue(LoopProbeTracker.isProbe(a.inner))
        XCTAssertTrue(LoopProbeTracker.isProbe(b.inner))
    }

    func testCorrectNonceAccepted() {
        let tracker = LoopProbeTracker()
        let hops = Self.hops(seed: 2)
        let encoded = LoopProbeTracker.encode(hopMeshIds: hops)
        let sentAt = LoopProbeTracker.nowMs() - 40
        tracker.rememberProbe(nonce: encoded.nonce, hopMeshIds: hops, sentAtMs: sentAt)
        XCTAssertTrue(tracker.recordAck(encoded.inner))
        XCTAssertTrue(tracker.hasSamplesFor(hops[0]))
        let rtt = tracker.rttP99Ms(hops[0])
        XCTAssertTrue(rtt >= 1 && rtt <= 1_000, "RTT from local sentAt, not payload (\(rtt))")
        XCTAssertEqual(tracker.failRate(hops[0]), 0)
        XCTAssertFalse(tracker.hasPendingNonce(encoded.nonce))
    }

    func testWrongNonceDropped() {
        let tracker = LoopProbeTracker()
        let hops = Self.hops(seed: 3)
        let encoded = LoopProbeTracker.encode(hopMeshIds: hops)
        tracker.rememberProbe(nonce: encoded.nonce, hopMeshIds: hops)
        var wrong = encoded.inner
        wrong[LoopProbeTracker.nonceOffset] ^= 0xFF
        XCTAssertFalse(tracker.recordAck(wrong))
        XCTAssertTrue(tracker.hasPendingNonce(encoded.nonce))
        XCTAssertFalse(tracker.hasSamplesFor(hops[0]))
    }

    func testTimeoutMarksFail() {
        let tracker = LoopProbeTracker()
        let hops = Self.hops(seed: 4)
        let encoded = LoopProbeTracker.encode(hopMeshIds: hops)
        let sentAt = LoopProbeTracker.nowMs()
        tracker.rememberProbe(nonce: encoded.nonce, hopMeshIds: hops, sentAtMs: sentAt)
        tracker.expireStale(now: sentAt + LoopProbeTracker.ackTimeoutMs + 1)
        XCTAssertFalse(tracker.hasPendingNonce(encoded.nonce))
        XCTAssertTrue(tracker.hasSamplesFor(hops[0]))
        XCTAssertEqual(tracker.failRate(hops[0]), 1.0)
        XCTAssertFalse(tracker.recordAck(encoded.inner))
    }

    func testReplayDropped() {
        let tracker = LoopProbeTracker()
        let hops = Self.hops(seed: 5)
        let encoded = LoopProbeTracker.encode(hopMeshIds: hops)
        tracker.rememberProbe(nonce: encoded.nonce, hopMeshIds: hops)
        XCTAssertTrue(tracker.recordAck(encoded.inner))
        XCTAssertFalse(tracker.recordAck(encoded.inner))
        XCTAssertEqual(tracker.failRate(hops[0]), 0)
    }

    private static func hops(seed: UInt8) -> [Data] {
        (0..<3).map { i in Data(repeating: seed &+ UInt8(i), count: 16) }
    }
}
