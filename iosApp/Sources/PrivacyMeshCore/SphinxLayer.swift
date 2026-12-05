import Foundation
import Security

/// Sphinx v2 wrap/peel. Constants and labels match Kotlin `SphinxLayer.kt`.
enum SphinxLayer {
    static let hops = 3
    static let keyLen = 32
    static let nonceLen = 12
    static let alphaLen = 32
    static let gammaLen = 16
    static let destLen = 16
    /// dest(16) + gamma(16) + delay(1) + nextPayloadTag(16). No hopsFromExit.
    static let blockLen = 49
    static let betaLen = blockLen * (hops + 1) // 196
    static let payloadLen = 204
    static let payloadTagLen = 16
    static let innerLen = payloadLen - payloadTagLen // 188
    static let destCoveredLen = innerLen - payloadTagLen // 172
    static let wireLen = alphaLen + betaLen + gammaLen + payloadLen // 448
    static let version = 2

    static let labelEnc = "sphinx-v2-enc"
    static let labelMac = "sphinx-v2-mac"
    static let labelPayload = "sphinx-v2-payload"
    static let labelPayloadMac = "sphinx-v2-payload-mac"
    static let labelBlind = "sphinx-v2-blind"
    static let labelNonce = "sphinx-v2-nonce"
    static let labelReplay = "sphinx-v2-replay"

    private static let gammaOffset = destLen
    private static let delayOffset = destLen + gammaLen
    private static let nextTagOffset = delayOffset + 1
    private static let alphaOffset = 0
    private static let betaOffset = alphaLen
    private static let gammaWireOffset = alphaLen + betaLen
    private static let payloadOffset = alphaLen + betaLen + gammaLen

    struct MixHop {
        var publicKey: Data
        var destinationHash: Data
        var delayBucket: Int
        init(publicKey: Data, destinationHash: Data, delayBucket: Int = 0) {
            self.publicKey = publicKey
            self.destinationHash = destinationHash
            self.delayBucket = delayBucket
        }
    }

    struct SphinxPacket {
        var alpha: Data
        var beta: Data
        var gamma: Data
        var payload: Data
    }

    struct PeelResult {
        var inner: Data
        var nextDest: Data
        var isExit: Bool
        var hopRecord: Data
        var payloadTag: Data
        var delayBucket: Int
        var replayTag: Data
        var packet: SphinxPacket
    }

    struct HopKeys {
        var enc: Data
        var mac: Data
        var payload: Data
        var nonce: Data
        var payloadMac: Data

        static func derive(_ s: Data) -> HopKeys {
            let nonceFull = HkdfHelper.derive(ikm: s, info: SphinxLayer.labelNonce, length: keyLen)
            return HopKeys(
                enc: HkdfHelper.derive(ikm: s, info: labelEnc, length: keyLen),
                mac: HkdfHelper.derive(ikm: s, info: labelMac, length: keyLen),
                payload: HkdfHelper.derive(ikm: s, info: labelPayload, length: keyLen),
                nonce: nonceFull.prefix(nonceLen),
                payloadMac: HkdfHelper.derive(ikm: s, info: labelPayloadMac, length: keyLen)
            )
        }
    }

    static func wrap(payload: Data, path: [MixHop]) -> Data? {
        wrapPacket(hops: path, innerPayload: payload).map { encode($0) }
    }

    static func wrapPacket(hops hopList: [MixHop], innerPayload: Data) -> SphinxPacket? {
        guard hopList.count == hops else { return nil }
        guard hopList.allSatisfy({ $0.publicKey.count == keyLen && $0.destinationHash.count == destLen }) else {
            return nil
        }
        if hopList.contains(where: { Curve25519Helper.isLowOrder($0.publicKey) }) { return nil }
        guard let payload = padPayload(innerPayload) else { return nil }

        let ephemeral = Curve25519Helper.generatePrivate()
        var alpha = Curve25519Helper.publicFromPrivate(ephemeral)
        var shared = [Data](repeating: Data(), count: hops)
        var keys = [HopKeys?](repeating: nil, count: hops)
        var alphas = [Data](repeating: Data(), count: hops)
        var priv = ephemeral

        for i in 0..<hops {
            alphas[i] = alpha
            let ss: Data?
            if i == 0 {
                ss = Curve25519Helper.sharedSecret(priv: priv, peerPublic: hopList[i].publicKey)
            } else {
                ss = Curve25519Helper.sharedSecretAccumulated(
                    accumulatedScalar: priv,
                    peerPublic: hopList[i].publicKey
                )
            }
            guard let ss else { return nil }
            shared[i] = ss
            keys[i] = HopKeys.derive(ss)
            let blind = HkdfHelper.derive(ikm: ss, info: labelBlind, length: keyLen)
            alpha = Curve25519Helper.blind(alpha: alpha, blind32: blind)
            let newPriv = Curve25519Helper.scalarProduct(priv, blind)
            priv = newPriv
        }

        let hopKeys = keys.compactMap { $0 }
        guard hopKeys.count == hops else { return nil }

        var prgStreams = hopKeys.map { ChaCha20.xor(key: $0.enc, nonce12: $0.nonce, data: Data(count: betaLen)) }
        var filler = Data(count: betaLen)
        let tail = betaLen - blockLen
        for i in 0..<(hops - 1) {
            for b in 0..<blockLen {
                var v = 0
                for j in i..<hops {
                    let offset = tail - max(0, j - i - 1) * blockLen + b
                    if offset >= 0 && offset < betaLen {
                        v ^= Int(prgStreams[j][offset])
                    }
                }
                filler[(i + 1) * blockLen + b] = UInt8(v & 0xff)
            }
        }
        prgStreams.removeAll()

        var beta = filler
        var gamma = Data(count: gammaLen)
        var payloadMut = payload
        let destCovered = payloadMut.prefix(destCoveredLen)
        var destMac = HkdfHelper.hmacSha256(key: hopKeys[hops - 1].payloadMac, data: destCovered)
            .prefix(payloadTagLen)
        payloadMut.replaceSubrange(destCoveredLen..<(destCoveredLen + payloadTagLen), with: destMac)
        var payloadCt = payloadMut
        var nextPayloadTag = Data(destMac)

        for i in stride(from: hops - 1, through: 0, by: -1) {
            let inner = ChaCha20.xor(
                key: hopKeys[i].payload,
                nonce12: hopKeys[i].nonce,
                data: payloadCt.prefix(innerLen)
            )
            payloadCt.replaceSubrange(0..<innerLen, with: inner)
            let hopTag = HkdfHelper.hmacSha256(key: hopKeys[i].payloadMac, data: payloadCt.prefix(innerLen))
                .prefix(payloadTagLen)
            payloadCt.replaceSubrange(innerLen..<payloadLen, with: hopTag)
            let block = routingBlock(
                hop: hopList[i],
                nextGamma: gamma,
                nextPayloadTag: nextPayloadTag
            )
            nextPayloadTag = Data(hopTag)
            var shifted = Data(count: betaLen)
            shifted.replaceSubrange(0..<blockLen, with: block)
            shifted.replaceSubrange(blockLen..<betaLen, with: beta.prefix(betaLen - blockLen))
            beta = ChaCha20.xor(key: hopKeys[i].enc, nonce12: hopKeys[i].nonce, data: shifted)
            gamma = hmacGamma(macKey: hopKeys[i].mac, alpha: alphas[i], beta: beta)
        }

        return SphinxPacket(alpha: alphas[0], beta: beta, gamma: gamma, payload: payloadCt)
    }

    static func peel(packet raw: Data, privateKey: Data) -> PeelResult? {
        guard let pkt = decode(raw) else { return nil }
        return processHop(nodePrivate: privateKey, packet: pkt)
    }

    static func processHop(nodePrivate: Data, packet: SphinxPacket) -> PeelResult? {
        if Curve25519Helper.isLowOrder(packet.alpha) { return nil }
        guard let ss = Curve25519Helper.sharedSecret(priv: nodePrivate, peerPublic: packet.alpha) else {
            return nil
        }
        let keys = HopKeys.derive(ss)
        let expected = hmacGamma(macKey: keys.mac, alpha: packet.alpha, beta: packet.beta)
        if !Curve25519Helper.constantTimeEquals(expected, packet.gamma) { return nil }

        let decryptedBeta = ChaCha20.xor(key: keys.enc, nonce12: keys.nonce, data: packet.beta)
        let dest = decryptedBeta.subdata(in: 0..<destLen)
        let nextGamma = decryptedBeta.subdata(in: gammaOffset..<delayOffset)
        let delay = Int(decryptedBeta[delayOffset])
        let hopRecord = decryptedBeta.subdata(in: 0..<blockLen)
        let nextPayloadTag = decryptedBeta.subdata(in: nextTagOffset..<(nextTagOffset + payloadTagLen))

        let rest = decryptedBeta.subdata(in: blockLen..<betaLen)
        let prg = ChaCha20.xor(key: keys.enc, nonce12: keys.nonce, data: Data(count: betaLen))
        var nextBeta = Data(count: betaLen)
        nextBeta.replaceSubrange(0..<rest.count, with: rest)
        nextBeta.replaceSubrange(rest.count..<betaLen, with: prg.suffix(blockLen))

        let blind = HkdfHelper.derive(ikm: ss, info: labelBlind, length: keyLen)
        let nextAlpha = Curve25519Helper.blind(alpha: packet.alpha, blind32: blind)

        let innerCt = packet.payload.prefix(innerLen)
        let receivedTag = packet.payload.subdata(in: innerLen..<payloadLen)
        let expectedTag = HkdfHelper.hmacSha256(key: keys.payloadMac, data: innerCt).prefix(payloadTagLen)
        if !Curve25519Helper.constantTimeEquals(Data(expectedTag), receivedTag) { return nil }

        let nextInner = ChaCha20.xor(key: keys.payload, nonce12: keys.nonce, data: Data(innerCt))
        let destCovered = nextInner.prefix(destCoveredLen)
        let destTag = nextInner.subdata(in: destCoveredLen..<innerLen)
        let expectedDest = HkdfHelper.hmacSha256(key: keys.payloadMac, data: destCovered)
            .prefix(payloadTagLen)
        let isExit = Curve25519Helper.constantTimeEquals(Data(expectedDest), destTag)
        var nextPayload = Data(count: payloadLen)
        nextPayload.replaceSubrange(0..<innerLen, with: nextInner)
        nextPayload.replaceSubrange(innerLen..<payloadLen, with: nextPayloadTag)

        let replayTag = HkdfHelper.derive(ikm: ss, info: labelReplay, length: keyLen)
        let nextPacket = SphinxPacket(alpha: nextAlpha, beta: nextBeta, gamma: nextGamma, payload: nextPayload)
        return PeelResult(
            inner: Data(nextInner),
            nextDest: dest,
            isExit: isExit,
            hopRecord: hopRecord,
            payloadTag: nextPayloadTag,
            delayBucket: delay,
            replayTag: replayTag,
            packet: nextPacket
        )
    }

    static func replayTag(nodePrivate: Data, alpha: Data) -> Data? {
        if Curve25519Helper.isLowOrder(alpha) { return nil }
        guard let ss = Curve25519Helper.sharedSecret(priv: nodePrivate, peerPublic: alpha) else { return nil }
        return HkdfHelper.derive(ikm: ss, info: labelReplay, length: keyLen)
    }

    static func encode(_ packet: SphinxPacket) -> Data {
        var out = Data(count: wireLen)
        out.replaceSubrange(alphaOffset..<betaOffset, with: packet.alpha)
        out.replaceSubrange(betaOffset..<gammaWireOffset, with: packet.beta)
        out.replaceSubrange(gammaWireOffset..<payloadOffset, with: packet.gamma)
        out.replaceSubrange(payloadOffset..<wireLen, with: packet.payload)
        return out
    }

    static func decode(_ raw: Data) -> SphinxPacket? {
        guard raw.count == wireLen else { return nil }
        return SphinxPacket(
            alpha: raw.subdata(in: alphaOffset..<betaOffset),
            beta: raw.subdata(in: betaOffset..<gammaWireOffset),
            gamma: raw.subdata(in: gammaWireOffset..<payloadOffset),
            payload: raw.subdata(in: payloadOffset..<wireLen)
        )
    }

    static func remapHops(_ hopsIn: [MixHop], lastDest: Data) -> [MixHop] {
    hopsIn.enumerated().map { i, hop in
        let dest = i < hopsIn.count - 1 ? hopsIn[i + 1].destinationHash : lastDest
        return MixHop(
            publicKey: hop.publicKey,
            destinationHash: dest.prefix(destLen),
            delayBucket: hop.delayBucket
        )
    }
    }

    static let paddedFrameSizes: Set<Int> = [450, 514, 578]

    static func padOutgoing(_ payload: Data) -> Data {
    if isPaddedFrame(payload) { return payload }
    guard payload.count == wireLen else { return payload }
    let paddingLens = [0, 64, 128]
    let paddingLen = paddingLens[Int.random(in: 0..<paddingLens.count)]
    let totalLen = wireLen + paddingLen
    var out = Data(count: 2 + totalLen)
    out[0] = UInt8((totalLen >> 8) & 0xff)
    out[1] = UInt8(totalLen & 0xff)
    out.replaceSubrange(2..<(2 + wireLen), with: payload)
    if paddingLen > 0 {
        var pad = Data(count: paddingLen)
        pad.withUnsafeMutableBytes { buf in
            _ = SecRandomCopyBytes(kSecRandomDefault, paddingLen, buf.baseAddress!)
        }
        out.replaceSubrange((2 + wireLen)..<(2 + totalLen), with: pad)
    }
    return out
    }

    static func unpadIncoming(_ frame: Data) -> Data {
    extractSphinx(frame) ?? frame
    }

    static func extractSphinx(_ frame: Data) -> Data? {
    if frame.count == wireLen { return frame }
    guard isPaddedFrame(frame) else { return nil }
    return frame.subdata(in: 2..<(2 + wireLen))
    }

    static func isPaddedFrame(_ frame: Data) -> Bool {
    guard paddedFrameSizes.contains(frame.count), frame.count >= 2 + wireLen else { return false }
    let totalLen = (Int(frame[0]) << 8) | Int(frame[1])
    guard totalLen + 2 == frame.count else { return false }
    let paddingLen = totalLen - wireLen
    return paddingLen == 0 || paddingLen == 64 || paddingLen == 128
    }

    private static func padPayload(_ inner: Data) -> Data? {
        if inner.count > destCoveredLen { return nil }
        var out = Data(count: innerLen)
        out.replaceSubrange(0..<inner.count, with: inner)
        return out
    }

    private static func routingBlock(
        hop: MixHop,
        nextGamma: Data,
        nextPayloadTag: Data
    ) -> Data {
        var block = Data(count: blockLen)
        block.replaceSubrange(0..<destLen, with: hop.destinationHash.prefix(destLen))
        block.replaceSubrange(gammaOffset..<(gammaOffset + gammaLen), with: nextGamma.prefix(gammaLen))
        block[delayOffset] = UInt8(max(0, min(255, hop.delayBucket)))
        block.replaceSubrange(nextTagOffset..<(nextTagOffset + payloadTagLen), with: nextPayloadTag.prefix(payloadTagLen))
        return block
    }

    private static func hmacGamma(macKey: Data, alpha: Data, beta: Data) -> Data {
        HkdfHelper.hmacSha256(key: macKey, data: alpha + beta).prefix(gammaLen)
    }
}
