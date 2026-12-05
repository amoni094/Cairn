import CryptoKit
import Foundation
import os.log
import Security
#if SWIFT_PACKAGE
import PrivacyMeshCore
#endif

/// Orchestrates bearers, mix tracking, Sphinx wrap/peel, cover traffic, loop probes.
final class MeshDaemon {
    var profile: RoutingProfile = .balanced
    var onTunWrite: ((Data) -> Void)?
    var statusText: String { "peers=\(tracker.all().count) mix=\(tracker.mixSet().count) ble=\(ble.canSend)" }

    let announce = AnnounceHandler()
    let tracker = MixCapableTracker()
    let replay = ReplayCache()
    let probes = LoopProbeTracker()
    let ble = BleBearer()
    let wifi = WifiLanBearer()
    let tor = TorClient()

    private(set) var mixPrivate = Data()
    private(set) var mixPublic = Data()
    private(set) var meshId = Data()
    private(set) var identitySeed = Data()
    private(set) var x25519Private = Data()
    private var signingKey: Curve25519.Signing.PrivateKey?
    private var running = false
    var batterySaverMode: Bool = false {
        didSet {
            if running, let t = coverTimer { scheduleCover(t) }
        }
    }
    private var coverTimer: DispatchSourceTimer?
    private var probeTimer: DispatchSourceTimer?
    private let queue = DispatchQueue(label: "com.privacymesh.daemon", qos: .utility)
    private var sessionCounter: UInt32 = 1
    private let log = OSLog(subsystem: "com.privacymesh.ios.tunnel", category: "daemon")

    func start(profile: RoutingProfile) {
        self.profile = profile
        replay.warmup()
        running = true
        identitySeed = IdentityStore.loadOrCreateSeed()
        x25519Private = IdentityStore.x25519Private(fromSeed: identitySeed)
        mixPrivate = Curve25519Helper.generatePrivate()
        mixPublic = Curve25519Helper.publicFromPrivate(mixPrivate)
        if let sk = try? Curve25519.Signing.PrivateKey(rawRepresentation: identitySeed) {
            signingKey = sk
            meshId = Curve25519Helper.meshId(ed25519Public: sk.publicKey.rawRepresentation)
        } else {
            // Seed is 32-byte identity seed, not necessarily an Ed25519 seed format CryptoKit accepts
            // as rawRepresentation (it is). Fallback: hash seed into a Signing key via regenerate.
            let sk = Curve25519.Signing.PrivateKey()
            signingKey = sk
            meshId = Curve25519Helper.meshId(ed25519Public: sk.publicKey.rawRepresentation)
        }

        ble.onPacket = { [weak self] data in self?.handleInbound(data, rf: true) }
        wifi.onPacket = { [weak self] data in self?.handleInbound(data, rf: false) }
        ble.start()
        wifi.start(meshId: meshId)
        _ = tor.probe()
        emitAnnounce()
        if profile.usesCoverTraffic { startCover() }
        startLoopProbes()
    }

    func stop() {
        running = false
        coverTimer?.cancel(); coverTimer = nil
        probeTimer?.cancel(); probeTimer = nil
        probes.clearAll()
        ble.stop()
        wifi.stop()
    }

    /// Identity rotation breaks linkability to past announces but does not unlink
    /// old announces already recorded by passive observers.
    func rotateIdentity() {
        IdentityStore.rotateIdentity()
        identitySeed = IdentityStore.loadOrCreateSeed()
        x25519Private = IdentityStore.x25519Private(fromSeed: identitySeed)
        mixPrivate = Curve25519Helper.generatePrivate()
        mixPublic = Curve25519Helper.publicFromPrivate(mixPrivate)
        if let sk = try? Curve25519.Signing.PrivateKey(rawRepresentation: identitySeed) {
            signingKey = sk
            meshId = Curve25519Helper.meshId(ed25519Public: sk.publicKey.rawRepresentation)
        }
        if running { emitAnnounce() }
    }

    /// TUN IPv4 datagram → mesh.
    func ingestFromTun(_ ipv4: Data) {
        guard running else { return }
        let sid = nextSession()
        guard let frame = MeshTunnelFrame.encode(sessionId: sid, payload: ipv4) else { return }
        queue.async { self.sendFrame(frame) }
    }

    func ingestFromMesh(_ inner: Data) {
        guard let decoded = MeshTunnelFrame.decode(inner) else { return }
        onTunWrite?(decoded.payload)
    }

    private func sendFrame(_ frame: Data) {
        if profile.usesSphinx {
            // MAX_PRIVACY requires 3 distinct mix nodes. If unavailable, frames are dropped rather than leaked in cleartext.
            guard let mixes = PathSelector.select(mixes: tracker.mixSet(), profile: profile),
                  mixes.count == SphinxLayer.hops else {
                os_log(.debug, log: log, "MAX_PRIVACY sphinx select failed; dropping frame")
                return
            }
            let hops = mixes.map {
                SphinxLayer.MixHop(publicKey: $0.mixPublicKey, destinationHash: $0.meshId, delayBucket: profile.sampleDelayBucket())
            }
            let routed = SphinxLayer.remapHops(hops, lastDest: meshId)
            guard let wire = SphinxLayer.wrap(payload: frame, path: routed) else {
                os_log(.debug, log: log, "MAX_PRIVACY sphinx wrap failed; dropping frame")
                return
            }
            sendOnBearers(wire, firstHopOnly: true)
        } else {
            sendOnBearers(frame)
        }
    }

    private func handleInbound(_ raw: Data, rf: Bool) {
        let onion = SphinxLayer.extractSphinx(raw)
        if onion == nil {
            if let peer = announce.parse(raw, isRfBearer: rf) {
                tracker.upsert(PeerInfo(
                    meshId: peer.meshId,
                    mixPublicKey: peer.mixPublicKey,
                    isMixCapable: peer.isMixCapable && peer.signatureValid,
                    lastSeen: peer.lastSeen,
                    isRf: rf
                ))
                return
            }
            deliverInner(raw)
            return
        }
        guard let onion else { return }
        guard let tag = SphinxLayer.replayTag(nodePrivate: mixPrivate, alpha: SphinxLayer.decode(onion)?.alpha ?? Data()) else {
            return
        }
        if replay.seen(tag) { return }
        guard let peeled = SphinxLayer.peel(packet: onion, privateKey: mixPrivate) else { return }
        if replay.checkAndRemember(peeled.replayTag) { return }
        let delay = profile.delayMsForBucket(peeled.delayBucket)
        let work = {
            guard self.running else { return }
            if Curve25519Helper.constantTimeEquals(peeled.nextDest, self.meshId) {
                self.deliverInner(peeled.inner)
            } else if peeled.isExit {
                self.sendOnBearers(peeled.inner)
            } else {
                self.sendOnBearers(SphinxLayer.encode(peeled.packet))
            }
        }
        if delay > 0 {
            queue.asyncAfter(deadline: .now() + .milliseconds(Int(delay)), execute: work)
        } else {
            work()
        }
    }

    private func deliverInner(_ payload: Data) {
        if MeshTunnelFrame.isCover(payload) { return }
        if LoopProbeTracker.isProbe(payload) {
            let nonceEnd = LoopProbeTracker.nonceOffset + LoopProbeTracker.nonceLen
            guard payload.count >= nonceEnd else { return }
            let nonce = payload.subdata(in: LoopProbeTracker.nonceOffset..<nonceEnd)
            if !probes.hasPendingNonce(nonce) { return }
            probes.recordAck(payload)
            return
        }
        if MeshTunnelFrame.isTunnel(payload) {
            ingestFromMesh(payload)
            return
        }
        if !payload.isEmpty && (payload[0] == LxmfEnvelope.versionV1 || payload[0] == LxmfEnvelope.versionV2) {
            if let env = LxmfEnvelope.decode(payload) {
                _ = LxmfEnvelope.open(recipientPrivate: x25519Private, envelope: env)
            }
            return
        }
    }

    private func sendOnBearers(_ packet: Data, firstHopOnly: Bool = false) {
        let framed = SphinxLayer.padOutgoing(packet)
        if firstHopOnly {
            if ble.canSend { _ = ble.send(framed); return }
            _ = wifi.send(framed)
            return
        }
        var sent = ble.send(framed)
        sent = wifi.send(framed) || sent
        if tor.isAvailable {
            let isolate = meshId.map { String(format: "%02x", $0) }.joined()
            sent = tor.send(
                payload: framed,
                destHost: isolate + ".mesh",
                destPort: 7788,
                isolateId: isolate
            ) || sent
        } else if profile == .maxPrivacy {
            os_log(.debug, log: log, "MAX_PRIVACY WAN blocked: Tor unavailable")
        }
        _ = sent
    }

    /// HTTP rendezvous is not implemented on iOS yet; MAX_PRIVACY still fail-closes without Tor.
    func shouldRegisterRendezvous() -> Bool {
        tor.shouldRegisterRendezvous(profile: profile)
    }

    private func emitAnnounce() {
        guard let sk = signingKey else { return }
        let flags: UInt8 = 0x01 // MIX_CAPABLE default on
        let body = AnnounceHandler.buildSigned(
            meshId: meshId,
            mixPublicKey: mixPublic,
            flags: flags,
            epochDay: AnnounceHandler.epochDay(),
            signPublicKey: sk.publicKey.rawRepresentation,
            jurisdiction: Data(),
            relayPublicKey: nil,
            signingKey: sk
        )
        _ = ble.send(body)
        _ = wifi.send(body)
    }

    private func startCover() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        scheduleCover(timer)
        timer.setEventHandler { [weak self] in
            self?.emitCover()
            if let self, let t = self.coverTimer { self.scheduleCover(t) }
        }
        timer.resume()
        coverTimer = timer
    }

    private func scheduleCover(_ timer: DispatchSourceTimer) {
        let meanMs = Double(profile.effectiveCoverIntervalMs(batterySaverMode: batterySaverMode))
        if meanMs <= 0 {
            timer.schedule(deadline: .now() + 1)
            return
        }
        var u = Double.random(in: 0..<1)
        while u <= 0 { u = Double.random(in: 0..<1) }
        let delay = max(0.001, -log(u) * (meanMs / 1000.0))
        timer.schedule(deadline: .now() + delay)
    }

    private func emitCover() {
        guard running, profile.coverIntervalMs > 0 else { return }
        let mixes = tracker.mixSet()
        guard !mixes.isEmpty else { return }
        let chosen = PathSelector.select(mixes: mixes, profile: profile) ?? []
        guard chosen.count == SphinxLayer.hops else { return }
        let hops = chosen.map {
            SphinxLayer.MixHop(publicKey: $0.mixPublicKey, destinationHash: $0.meshId, delayBucket: profile.sampleDelayBucket())
        }
        let last = chosen.last!.meshId
        let routed = SphinxLayer.remapHops(hops, lastDest: last)
        var inner = Data(count: SphinxLayer.destCoveredLen)
        inner.withUnsafeMutableBytes { buf in
            _ = SecRandomCopyBytes(kSecRandomDefault, buf.count, buf.baseAddress!)
        }
        inner[0] = MeshTunnelFrame.cover0
        inner[1] = MeshTunnelFrame.cover1
        guard let wire = SphinxLayer.wrap(payload: inner, path: routed) else { return }
        sendOnBearers(wire, firstHopOnly: true)
    }

    private func startLoopProbes() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 60, repeating: 60)
        timer.setEventHandler { [weak self] in self?.tickProbe() }
        timer.resume()
        probeTimer = timer
    }

    private func tickProbe() {
        probes.expireStale()
        guard running, profile == .maxPrivacy else { return }
        guard let mixes = PathSelector.select(mixes: tracker.mixSet(), profile: profile), mixes.count == SphinxLayer.hops else { return }
        let encoded = LoopProbeTracker.encode()
        let hops = mixes.map {
            SphinxLayer.MixHop(publicKey: $0.mixPublicKey, destinationHash: $0.meshId, delayBucket: profile.sampleDelayBucket())
        }
        let routed = SphinxLayer.remapHops(hops, lastDest: meshId)
        guard let wire = SphinxLayer.wrap(payload: encoded.inner, path: routed) else { return }
        sendOnBearers(wire, firstHopOnly: true)
        probes.rememberProbe(nonce: encoded.nonce, hopMeshIds: mixes.map { $0.meshId })
        let nonce = encoded.nonce
        queue.asyncAfter(deadline: .now() + 60) { [weak self] in
            guard let self, self.running else { return }
            self.probes.expireNonce(nonce)
        }
    }

    private func nextSession() -> UInt32 {
        sessionCounter &+= 1
        return sessionCounter
    }
}
