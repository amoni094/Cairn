package com.cairn.core.crypto

import javax.inject.Inject
import javax.inject.Singleton

import com.cairn.core.util.AppResult
import com.cairn.core.util.constantTimeEquals
import java.security.SecureRandom

/**
 * Sphinx v2: 3 fixed hops, per-hop HKDF domain labels, ChaCha20 SPRP XOR
 * on the mix payload (not AEAD), 128-bit truncated HMAC gamma over
 * (alpha || beta), plus a 16-byte payload MAC so an active relay cannot
 * bitflip the payload undetected. Nonce is KDF(s_i, "sphinx-v2-nonce"), never a sender
 * counter. Alpha is rejected if it is a Curve25519 low-order point.
 *
 * Wire length is unchanged ([WIRE_LEN]=448). Payload layout is
 * [INNER_LEN] ciphertext || [PAYLOAD_TAG_LEN] HMAC. Each hop record in
 * beta carries the next hop's payload tag so relays verify EtM; there is
 * no zero-tag skip. No v1 interop.
 */
@Singleton
class SphinxLayer @Inject constructor(
    private val nacl: NaclBridge,
) {
    constructor() : this(NaclBridge())

    /** One mix hop: X25519 public key, 16-byte destination hash, delay bucket. */
    data class MixHop(
        val publicKey: ByteArray,
        val destinationHash: ByteArray,
        val delayBucket: Int = 0,
    )

    /** On-wire Sphinx packet: alpha || beta || gamma || payload. */
    data class SphinxPacket(
        val alpha: ByteArray,
        val beta: ByteArray,
        val gamma: ByteArray,
        val payload: ByteArray,
    ) {
        init {
            require(alpha.size == ALPHA_LEN)
            require(beta.size == BETA_LEN)
            require(gamma.size == GAMMA_LEN)
            require(payload.size == PAYLOAD_LEN)
        }
    }

    /** Result of peeling one hop: next dest, delay, forwarded packet, replay tag. */
    data class PeeledHop(
        val nextDestination: ByteArray,
        val delayBucket: Int,
        val packet: SphinxPacket,
        val replayTag: ByteArray,
        /**
         * True iff the dest-MAC over the peeled inner verified. Relays see a
         * mismatch and forward the remaining onion; the exit mix forwards inner.
         * Position-in-path is never written on the wire.
         */
        val isExit: Boolean,
        /**
         * Payload EtM tag the next hop must verify. Also written at
         * [INNER_LEN] of [packet].payload so encode() forwards it.
         */
        val nextPayloadTag: ByteArray,
        /** Decrypted routing block ([BLOCK_LEN]); tests assert no position field. */
        val hopRecord: ByteArray,
    )

    /** Build a 3-hop Sphinx packet around [innerPayload]. */
    fun wrap(
        hops: List<MixHop>,
        innerPayload: ByteArray,
        rng: SecureRandom = SecureRandom(),
    ): AppResult<SphinxPacket> {
        if (hops.size != HOPS) {
            return AppResult.Failure("Phase 1 Sphinx requires exactly $HOPS hops")
        }
        if (hops.any { it.publicKey.size != KEY_LEN || it.destinationHash.size != DEST_LEN }) {
            return AppResult.Failure("Invalid mix hop key or destination length")
        }
        if (hops.any { Curve25519.isLowOrder(it.publicKey) }) {
            return AppResult.Failure("Mix public key failed low-order check")
        }
        if (!nacl.isAvailable && !nacl.allowFallback) {
            return AppResult.Failure("libsodium required for Sphinx wrap; software X25519 fallback disabled")
        }
        val payload = when (val padded = padPayload(innerPayload)) {
            is AppResult.Failure -> return padded
            is AppResult.Success -> padded.value
        }
        val ephemeral = Curve25519.generatePrivate(rng)
        var alpha = Curve25519.publicFromPrivate(ephemeral)
        val shared = Array(HOPS) { ByteArray(0) }
        val keys = Array(HOPS) { HopKeys.empty() }
        val alphas = Array(HOPS) { ByteArray(0) }
        var priv = ephemeral
        try {
            for (i in 0 until HOPS) {
                alphas[i] = alpha
                // For hop 0: priv == ephemeral (clamped); use sharedSecret which re-clamps (idempotent).
                // For hop i>0: priv is an accumulated scalar = ephemeral * b0 * ... * b_{i-1} (mod l),
                // already incorporating clamped blinding factors. Do NOT re-clamp or the relationship
                // X25519(priv_acc, hop_pub) == X25519(hop_priv, alpha_i) would break.
                // Hop 0 scalar is RFC-clamped ephemeral — libsodium crypto_scalarmult
                // (and software sharedSecret) re-clamp idempotently. Hops i>0 use an
                // accumulated scalar; re-clamping would break peel, so never nacl there.
                val ss = if (i == 0) {
                    if (nacl.isAvailable) nacl.curve25519DH(priv, hops[i].publicKey)
                    else Curve25519.sharedSecret(priv, hops[i].publicKey)
                } else {
                    Curve25519.sharedSecretAccumulated(priv, hops[i].publicKey)
                } ?: return AppResult.Failure("X25519 rejected mix public key")
                try {
                    shared[i] = ss
                    keys[i] = HopKeys.derive(ss)
                    val blind = HkdfSha256.derive(ss, LABEL_BLIND, KEY_LEN)
                    try {
                        alpha = Curve25519.blind(alpha, blind)
                        // Accumulate: newPriv = priv * blind (mod group order) so that
                        // X25519(newPriv, hop_pub) == X25519(hop_priv, alpha) for all future hops.
                        val newPriv = Curve25519.scalarProduct(priv, blind)
                        if (priv !== ephemeral) priv.fill(0)
                        priv = newPriv
                    } finally {
                        blind.fill(0)
                    }
                } finally {
                    ss.fill(0)
                }
            }
            // Sphinx filler: sets filler[(i+1)*B..(i+2)*B-1] for each i in 0..HOPS-2
            // so that peel i's reconstructed nextBeta tail equals keystream_i[tail..],
            // which makes the gamma check for hop i+1 pass. Formula derived from the
            // requirement that beta_{i+1}[tail..tail+B] == ks_i[tail..tail+B]:
            //
            //   filler[(i+1)*B + b] = XOR_j{i..HOPS-1}( ks_j[ tail - max(0,j-i-1)*B + b ] )
            //
            // where tail = BETA_LEN - BLOCK_LEN.
            // All keystreams are computed upfront and wiped after this block.
            val prgStreams = Array(HOPS) { i -> ChaCha20.xor(keys[i].enc, keys[i].nonce, ByteArray(BETA_LEN)) }
            val filler = ByteArray(BETA_LEN)
            val tail = BETA_LEN - BLOCK_LEN
            for (i in 0 until HOPS - 1) {
                for (b in 0 until BLOCK_LEN) {
                    var v = 0
                    for (j in i until HOPS) {
                        val offset = tail - maxOf(0, j - i - 1) * BLOCK_LEN + b
                        if (offset in 0 until BETA_LEN) {
                            v = v xor (prgStreams[j][offset].toInt() and 0xFF)
                        }
                    }
                    filler[(i + 1) * BLOCK_LEN + b] = v.toByte()
                }
            }
            prgStreams.forEach { it.fill(0) }
            var beta = filler
            var gamma = ByteArray(GAMMA_LEN)
            // Destination payload MAC lives in the last 16 bytes of INNER so the
            // exit hop can authenticate plaintext after outer tags are consumed.
            val destCovered = payload.copyOf(DEST_COVERED_LEN)
            val destMac = HkdfSha256.hmacSha256(keys[HOPS - 1].payloadMac, destCovered)
                .copyOf(PAYLOAD_TAG_LEN)
            destMac.copyInto(payload, DEST_COVERED_LEN)
            destCovered.fill(0)
            var payloadCt = ByteArray(PAYLOAD_LEN)
            payload.copyInto(payloadCt)
            // Each hop i's beta carries payloadTag[i+1] (or dest-MAC at the exit)
            // so processHop can attach it after peel. Without this, only hop 0
            // has a non-zero payload tag on the wire and relays skip EtM.
            var nextPayloadTag = destMac.copyOf()
            destMac.fill(0)
            try {
                for (i in HOPS - 1 downTo 0) {
                    val inner = ChaCha20.xor(keys[i].payload, keys[i].nonce, payloadCt.copyOf(INNER_LEN))
                    inner.copyInto(payloadCt)
                    inner.fill(0)
                    val hopTag = HkdfSha256.hmacSha256(keys[i].payloadMac, payloadCt.copyOf(INNER_LEN))
                        .copyOf(PAYLOAD_TAG_LEN)
                    hopTag.copyInto(payloadCt, INNER_LEN)
                    val block = routingBlock(
                        hops[i],
                        gamma,
                        nextPayloadTag = nextPayloadTag,
                    )
                    hopTag.copyInto(nextPayloadTag)
                    hopTag.fill(0)
                    val shifted = ByteArray(BETA_LEN)
                    block.copyInto(shifted, 0, 0, BLOCK_LEN)
                    beta.copyInto(shifted, BLOCK_LEN, 0, BETA_LEN - BLOCK_LEN)
                    beta = ChaCha20.xor(keys[i].enc, keys[i].nonce, shifted)
                    gamma = hmacGamma(keys[i].mac, alphas[i], beta)
                }
            } finally {
                nextPayloadTag.fill(0)
            }
            return AppResult.Success(
                SphinxPacket(alpha = alphas[0], beta = beta, gamma = gamma, payload = payloadCt),
            )
        } finally {
            ephemeral.fill(0)
            if (priv !== ephemeral) priv.fill(0)
            shared.forEach { it.fill(0) }
            keys.forEach {
                it.enc.fill(0)
                it.mac.fill(0)
                it.payload.fill(0)
                it.nonce.fill(0)
                it.payloadMac.fill(0)
            }
        }
    }

    /** Peel one hop: verify gamma, decrypt beta/payload, blind alpha, emit replay tag. */
    fun processHop(nodePrivate: ByteArray, packet: SphinxPacket): AppResult<PeeledHop> {
        if (!nacl.isAvailable && !nacl.allowFallback) {
            return AppResult.Failure("libsodium required for Sphinx peel; software X25519 fallback disabled")
        }
        if (Curve25519.isLowOrder(packet.alpha)) {
            return AppResult.Failure("Rejected low-order alpha")
        }
        val ss = peelDh(nodePrivate, packet.alpha)
            ?: return AppResult.Failure("Rejected identity/low-order shared secret")
        var keys = HopKeys.empty()
        try {
            keys = HopKeys.derive(ss)
            val expected = hmacGamma(keys.mac, packet.alpha, packet.beta)
            if (!expected.constantTimeEquals(packet.gamma)) {
                return AppResult.Failure("Sphinx gamma mismatch")
            }
            val decryptedBeta = ChaCha20.xor(keys.enc, keys.nonce, packet.beta)
            val dest = decryptedBeta.copyOfRange(0, DEST_LEN)
            val nextGamma = decryptedBeta.copyOfRange(GAMMA_OFFSET, DELAY_OFFSET)
            val delay = decryptedBeta[DELAY_OFFSET].toInt() and 0xFF
            val hopRecord = decryptedBeta.copyOfRange(0, BLOCK_LEN)
            val nextPayloadTag = decryptedBeta.copyOfRange(
                NEXT_TAG_OFFSET,
                NEXT_TAG_OFFSET + PAYLOAD_TAG_LEN,
            )
            // Danezis peel: shift β left by BLOCK_LEN, append PRG suffix from the same enc stream.
            val rest = decryptedBeta.copyOfRange(BLOCK_LEN, BETA_LEN)
            val prg = ChaCha20.xor(keys.enc, keys.nonce, ByteArray(BETA_LEN))
            val nextBeta = ByteArray(BETA_LEN)
            rest.copyInto(nextBeta, 0, 0, rest.size)
            // Append the last BLOCK_LEN bytes of the PRG stream as the new filler tail.
            prg.copyInto(nextBeta, rest.size, BETA_LEN - BLOCK_LEN, BETA_LEN)
            val blind = HkdfSha256.derive(ss, LABEL_BLIND, KEY_LEN)
            val nextAlpha = try {
                Curve25519.blind(packet.alpha, blind)
            } finally {
                blind.fill(0)
            }
            val innerCt = packet.payload.copyOf(INNER_LEN)
            val receivedTag = packet.payload.copyOfRange(INNER_LEN, PAYLOAD_LEN)
            val expectedTag = HkdfSha256.hmacSha256(keys.payloadMac, innerCt).copyOf(PAYLOAD_TAG_LEN)
            try {
                if (!expectedTag.constantTimeEquals(receivedTag)) {
                    return AppResult.Failure("Sphinx payload MAC mismatch")
                }
            } finally {
                expectedTag.fill(0)
                receivedTag.fill(0)
            }
            val nextInner = ChaCha20.xor(keys.payload, keys.nonce, innerCt)
            innerCt.fill(0)
            val destCovered = nextInner.copyOf(DEST_COVERED_LEN)
            val destTag = nextInner.copyOfRange(DEST_COVERED_LEN, INNER_LEN)
            val expectedDest = HkdfSha256.hmacSha256(keys.payloadMac, destCovered)
                .copyOf(PAYLOAD_TAG_LEN)
            val isExit = try {
                expectedDest.constantTimeEquals(destTag)
            } finally {
                expectedDest.fill(0)
                destCovered.fill(0)
                destTag.fill(0)
            }
            val nextPayload = ByteArray(PAYLOAD_LEN)
            nextInner.copyInto(nextPayload)
            nextPayloadTag.copyInto(nextPayload, INNER_LEN)
            nextInner.fill(0)
            val replayTag = HkdfSha256.derive(ss, LABEL_REPLAY, KEY_LEN)
            return AppResult.Success(
                PeeledHop(
                    nextDestination = dest,
                    delayBucket = delay,
                    packet = SphinxPacket(nextAlpha, nextBeta, nextGamma, nextPayload),
                    replayTag = replayTag,
                    isExit = isExit,
                    nextPayloadTag = nextPayloadTag,
                    hopRecord = hopRecord,
                ),
            )
        } finally {
            ss.fill(0)
            keys.enc.fill(0)
            keys.mac.fill(0)
            keys.payload.fill(0)
            keys.nonce.fill(0)
            keys.payloadMac.fill(0)
        }
    }

    /**
     * Replay tag from DH(ss) only — no beta/payload decrypt. Callers must
     * [ReplayCache.seen] this tag before [processHop] and [ReplayCache.remember]
     * only after processHop succeeds.
     */
    fun replayTag(nodePrivate: ByteArray, alpha: ByteArray): ByteArray? {
        if (Curve25519.isLowOrder(alpha)) return null
        val ss = peelDh(nodePrivate, alpha) ?: return null
        return try {
            HkdfSha256.derive(ss, LABEL_REPLAY, KEY_LEN)
        } finally {
            ss.fill(0)
        }
    }

    /** Concatenate [packet] fields into a fixed-length wire blob. */
    fun encode(packet: SphinxPacket): ByteArray {
        val out = ByteArray(WIRE_LEN)
        packet.alpha.copyInto(out, ALPHA_OFFSET)
        packet.beta.copyInto(out, BETA_OFFSET)
        packet.gamma.copyInto(out, GAMMA_WIRE_OFFSET)
        packet.payload.copyInto(out, PAYLOAD_OFFSET)
        return out
    }

    /** Parse a [WIRE_LEN] blob, or null if the length is wrong. */
    fun decode(raw: ByteArray): SphinxPacket? {
        if (raw.size != WIRE_LEN) return null
        return SphinxPacket(
            alpha = raw.copyOfRange(ALPHA_OFFSET, BETA_OFFSET),
            beta = raw.copyOfRange(BETA_OFFSET, GAMMA_WIRE_OFFSET),
            gamma = raw.copyOfRange(GAMMA_WIRE_OFFSET, PAYLOAD_OFFSET),
            payload = raw.copyOfRange(PAYLOAD_OFFSET, WIRE_LEN),
        )
    }

    /** Mix-node peel DH: libsodium when loaded, variable-time software otherwise. */
    private fun peelDh(nodePrivate: ByteArray, alpha: ByteArray): ByteArray? {
        return if (nacl.isAvailable) nacl.curve25519DH(nodePrivate, alpha)
        else Curve25519.sharedSecret(nodePrivate, alpha)
    }

    private fun padPayload(inner: ByteArray): AppResult<ByteArray> {
        if (inner.size > DEST_COVERED_LEN) {
            return AppResult.Failure("Sphinx inner payload exceeds dest-covered length")
        }
        val out = ByteArray(INNER_LEN)
        inner.copyInto(out, 0, 0, inner.size)
        return AppResult.Success(out)
    }

    private fun routingBlock(
        hop: MixHop,
        nextGamma: ByteArray,
        nextPayloadTag: ByteArray,
    ): ByteArray {
        val block = ByteArray(BLOCK_LEN)
        hop.destinationHash.copyInto(block, 0, 0, DEST_LEN)
        nextGamma.copyInto(block, GAMMA_OFFSET, 0, GAMMA_LEN)
        block[DELAY_OFFSET] = hop.delayBucket.coerceIn(0, 255).toByte()
        nextPayloadTag.copyInto(block, NEXT_TAG_OFFSET, 0, PAYLOAD_TAG_LEN)
        return block
    }

    private fun hmacGamma(macKey: ByteArray, alpha: ByteArray, beta: ByteArray): ByteArray {
        val mac = HkdfSha256.hmacSha256(macKey, alpha + beta)
        return mac.copyOf(GAMMA_LEN)
    }

    private data class HopKeys(
        val enc: ByteArray,
        val mac: ByteArray,
        val payload: ByteArray,
        val nonce: ByteArray,
        val payloadMac: ByteArray,
    ) {
        companion object {
            fun empty() = HopKeys(
                ByteArray(0),
                ByteArray(0),
                ByteArray(0),
                ByteArray(0),
                ByteArray(0),
            )

            fun derive(s: ByteArray): HopKeys {
                val nonceFull = HkdfSha256.derive(s, LABEL_NONCE, KEY_LEN)
                try {
                    return HopKeys(
                        enc = HkdfSha256.derive(s, LABEL_ENC, KEY_LEN),
                        mac = HkdfSha256.derive(s, LABEL_MAC, KEY_LEN),
                        payload = HkdfSha256.derive(s, LABEL_PAYLOAD, KEY_LEN),
                        nonce = nonceFull.copyOf(NONCE_LEN),
                        payloadMac = HkdfSha256.derive(s, LABEL_PAYLOAD_MAC, KEY_LEN),
                    )
                } finally {
                    nonceFull.fill(0)
                }
            }
        }
    }

    companion object {
        const val HOPS = 3
        const val KEY_LEN = 32
        const val NONCE_LEN = 12
        const val ALPHA_LEN = 32
        const val GAMMA_LEN = 16
        const val DEST_LEN = 16
        /** dest(16) + gamma(16) + delay(1) + nextPayloadTag(16). No hopsFromExit. */
        const val BLOCK_LEN = 49
        const val BETA_LEN = BLOCK_LEN * (HOPS + 1)
        /** Grown by 4 vs 200 so WIRE_LEN stays 448 after BLOCK_LEN -1 (beta -4). */
        const val PAYLOAD_LEN = 204
        const val PAYLOAD_TAG_LEN = 16
        const val INNER_LEN = PAYLOAD_LEN - PAYLOAD_TAG_LEN
        const val DEST_COVERED_LEN = INNER_LEN - PAYLOAD_TAG_LEN
        const val WIRE_LEN = ALPHA_LEN + BETA_LEN + GAMMA_LEN + PAYLOAD_LEN
        /** u16 big-endian length prefix on the outer bearer frame. */
        const val FRAME_LEN_PREFIX = 2
        /** Random padding bucket lengths (bytes) appended after the Sphinx blob. */
        val PADDING_LENS: IntArray = intArrayOf(0, 64, 128)
        /** Outer frame sizes: 2 + 448 + {0,64,128} = 450 / 514 / 578. */
        val PADDED_FRAME_SIZES: IntArray = intArrayOf(450, 514, 578)
        const val MAX_PADDED_FRAME = 578
        const val VERSION = 2
        const val WIRE_VERSION_LABEL = "sphinx-v2"
        const val LABEL_ENC = "sphinx-v2-enc"
        const val LABEL_MAC = "sphinx-v2-mac"
        const val LABEL_PAYLOAD = "sphinx-v2-payload"
        const val LABEL_PAYLOAD_MAC = "sphinx-v2-payload-mac"
        const val LABEL_BLIND = "sphinx-v2-blind"
        const val LABEL_NONCE = "sphinx-v2-nonce"
        const val LABEL_REPLAY = "sphinx-v2-replay"
        private const val GAMMA_OFFSET = DEST_LEN
        private const val DELAY_OFFSET = DEST_LEN + GAMMA_LEN
        private const val NEXT_TAG_OFFSET = DELAY_OFFSET + 1
        private const val ALPHA_OFFSET = 0
        private const val BETA_OFFSET = ALPHA_LEN
        private const val GAMMA_WIRE_OFFSET = ALPHA_LEN + BETA_LEN
        private const val PAYLOAD_OFFSET = ALPHA_LEN + BETA_LEN + GAMMA_LEN

        /**
         * Wrap a [WIRE_LEN] Sphinx blob in an outer length-prefixed frame with a
         * random size bucket. Non-Sphinx payloads (announces) pass through.
         * Already-framed packets are not wrapped again.
         */
        fun padOutgoing(payload: ByteArray, rng: SecureRandom = SecureRandom()): ByteArray =
            padOutgoing(payload, PADDING_LENS[rng.nextInt(PADDING_LENS.size)], rng)

        fun padOutgoing(payload: ByteArray, paddingLen: Int, rng: SecureRandom): ByteArray {
            if (isPaddedFrame(payload)) return payload
            if (payload.size != WIRE_LEN) return payload
            require(paddingLen == 0 || paddingLen == 64 || paddingLen == 128) {
                "paddingLen must be 0, 64, or 128"
            }
            val totalLen = WIRE_LEN + paddingLen
            val out = ByteArray(FRAME_LEN_PREFIX + totalLen)
            out[0] = (totalLen ushr 8).toByte()
            out[1] = totalLen.toByte()
            payload.copyInto(out, FRAME_LEN_PREFIX)
            if (paddingLen > 0) {
                val pad = ByteArray(paddingLen)
                rng.nextBytes(pad)
                pad.copyInto(out, FRAME_LEN_PREFIX + WIRE_LEN)
                pad.fill(0)
            }
            return out
        }

        /** Extract inner Sphinx, or return [frame] unchanged for non-onion payloads. */
        fun unpadIncoming(frame: ByteArray): ByteArray = extractSphinx(frame) ?: frame

        /** [WIRE_LEN] Sphinx from a padded frame, a bare Sphinx blob, or null. */
        fun extractSphinx(frame: ByteArray): ByteArray? {
            if (frame.size == WIRE_LEN) return frame
            if (!isPaddedFrame(frame)) return null
            return frame.copyOfRange(FRAME_LEN_PREFIX, FRAME_LEN_PREFIX + WIRE_LEN)
        }

        fun isPaddedFrame(frame: ByteArray): Boolean {
            if (frame.size != 450 && frame.size != 514 && frame.size != 578) return false
            if (frame.size < FRAME_LEN_PREFIX + WIRE_LEN) return false
            val totalLen = ((frame[0].toInt() and 0xff) shl 8) or (frame[1].toInt() and 0xff)
            if (totalLen + FRAME_LEN_PREFIX != frame.size) return false
            val paddingLen = totalLen - WIRE_LEN
            return paddingLen == 0 || paddingLen == 64 || paddingLen == 128
        }
    }
}
