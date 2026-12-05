package com.privacymesh.core.network

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.messaging.LxmfSealedEnvelope
import com.privacymesh.core.messaging.SphinxEgress
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.wipe
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.math.max
import kotlin.math.min
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * LXMF-layer dummy partner traffic. Produces a valid [LxmfSealedEnvelope] `0xA2`
 * sealed to a throwaway X25519 key, wrapped in Sphinx to a real announced peer.
 * The exit mix attempts delivery; the recipient's [LxmfSealedEnvelope.openV2]
 * fails GCM and they drop it. Indistinguishable from a real LXMF message.
 *
 * Occupies the Loopix cover slot below real DraftQueue traffic and above
 * COVER_MAGIC Sphinx dummies. Credits are coupled to real sends (3 per send,
 * cap 24) and expire after [CREDIT_TTL_MS] instead of flushing.
 */
@Singleton
class DummyPartnerEmitter @Inject constructor(
    private val tracker: MixCapableTracker,
    private val keys: KeyManager,
    private val gate: DummyPartnerGate,
    private val pathSelector: PathSelector,
    private val sphinx: SphinxLayer,
    private val envelope: LxmfSealedEnvelope,
    private val preferences: MeshPreferences? = null,
) {
    private val readyQueue = ArrayDeque<DummyPayload>(QUEUE_CAP)
    private val creditAtomic = AtomicInteger(0)
    private val emaGapMs = AtomicLong(DEFAULT_EMA_GAP_MS)
    private val lastSentMs = AtomicLong(0L)
    private val rng = SecureRandom()

    /** Production samples Exp(ema/3); tests pin this. */
    internal var delaySampler: (Double) -> Long = { CoverTrafficEmitter.sampleExpDelayMs(it) }

    /** Production wall clock; tests jump this for credit expiry. */
    internal var nowMs: () -> Long = { System.currentTimeMillis() }

    /** Production reads [MeshPreferences.cachedProfile]; tests override. */
    internal var profileProvider: () -> RoutingProfile = {
        preferences?.cachedProfile ?: RoutingProfile.MAX_PRIVACY
    }

    /** Null means use [DummyPartnerGate.allowed]. */
    internal var allowedOverride: Boolean? = null

    /** Override self mesh id so tests skip KeyManager. */
    internal var selfMeshIdOverride: ByteArray? = null

    internal var lastBuildFail: String? = null

    internal var scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    internal fun creditCount(): Int = creditAtomic.get()

    /**
     * Called by [com.privacymesh.core.messaging.DraftQueue] after STATUS_SENT.
     * SOS / INTERNET_DOWN_RELAY never accumulate dummy credits.
     */
    fun onRealSent(realDestMeshId: ByteArray, padBucket: Int) {
        val profile = profileProvider()
        if (profile == RoutingProfile.SOS || profile == RoutingProfile.INTERNET_DOWN_RELAY) return
        val n = CREDITS_PER_SEND
        val now = nowMs()
        val prevSent = lastSentMs.getAndSet(now)
        val gap = if (prevSent == 0L) {
            DEFAULT_EMA_GAP_MS
        } else {
            (now - prevSent).coerceIn(MIN_GAP_MS, MAX_GAP_MS)
        }
        emaGapMs.updateAndGet { old -> (0.3 * gap + 0.7 * old).toLong() }
        val before = creditAtomic.get()
        val after = creditAtomic.updateAndGet { min(it + n, n * CREDIT_CAP_MULT) }
        val added = after - before
        if (added > 0) scheduleDrainCredits(added, padBucket, realDestMeshId.copyOf())
    }

    /** Called by [CoverTrafficEmitter] on each tick — non-blocking. */
    fun pollReady(): DummyPayload? {
        if (!gateAllowed()) return null
        synchronized(readyQueue) {
            return if (readyQueue.isNotEmpty()) readyQueue.removeFirst() else null
        }
    }

    /** Test hook: push a prebuilt dummy into the ready queue. */
    internal fun enqueueReady(payload: DummyPayload) {
        synchronized(readyQueue) {
            if (readyQueue.size < QUEUE_CAP) readyQueue.addLast(payload)
        }
    }

    private fun gateAllowed(): Boolean = allowedOverride ?: gate.allowed()

    private fun scheduleDrainCredits(count: Int, padBucket: Int, excludeDest: ByteArray) {
        val createdAt = nowMs()
        val mean = emaGapMs.get() / 3.0
        repeat(count) {
            scope.launch {
                val wait = delaySampler(mean).coerceAtLeast(0L)
                if (wait > 0L) delay(wait)
                creditAtomic.updateAndGet { max(0, it - 1) }
                if (nowMs() - createdAt > CREDIT_TTL_MS) {
                    lastBuildFail = "credit-expired"
                    return@launch
                }
                val dummy = buildDummy(padBucket, excludeDest) ?: return@launch
                synchronized(readyQueue) {
                    if (readyQueue.size < QUEUE_CAP) readyQueue.addLast(dummy)
                }
            }
        }
    }

    internal suspend fun buildDummyForTest(padBucket: Int, excludeDest: ByteArray): DummyPayload? =
        buildDummy(padBucket, excludeDest)

    private suspend fun buildDummy(padBucket: Int, excludeDest: ByteArray): DummyPayload? {
        lastBuildFail = null
        val profile = profileProvider()
        val self = selfMeshIdOverride?.copyOf() ?: keys.meshId().getOrNull()
        if (self == null) {
            lastBuildFail = "no-self-mesh-id"
            return null
        }
        try {
            val announced = tracker.snapshot.value
            val excludingSelf = announced.filter { peer -> !peer.meshId.contentEquals(self) }
            if (excludingSelf.size < 2) {
                lastBuildFail = "dest-pool ${excludingSelf.size} < 2 (announced=${announced.size})"
                return null
            }
            val dests = excludingSelf.filter { peer -> !peer.meshId.contentEquals(excludeDest) }
            if (dests.isEmpty()) {
                lastBuildFail = "no dest after exclude"
                return null
            }
            val destPeer = dests[rng.nextInt(dests.size)]
            val destMeshId = destPeer.meshId.copyOf(SphinxLayer.DEST_LEN)

            val throwawayPriv = Curve25519.generatePrivate(rng)
            val throwawayPk = Curve25519.publicFromPrivate(throwawayPriv)
            throwawayPriv.wipe()

            val bucket = padBucket.coerceIn(PAD_BUCKET_MIN, PAD_BUCKET_MAX)
            val plaintext = ByteArray((bucket - 1).coerceAtLeast(1)).also { rng.nextBytes(it) }
            val sealed = when (val r = envelope.sealV2(throwawayPk, plaintext)) {
                is AppResult.Failure -> {
                    lastBuildFail = "sealV2 ${r.message}"
                    return null
                }
                is AppResult.Success -> r.value
            }
            plaintext.wipe()
            throwawayPk.wipe()
            val lxmfWire = envelope.encode(sealed)

            val mixes = tracker.mixSet()
            val candidates = mixes.map { peer ->
                PathSelector.CandidateHop(
                    peer = peer,
                    inboundBearer = peer.inboundBearer,
                    estimatedRttMs = 50L,
                    loopFailRate = 0.0,
                    geographicRegion = peer.jurisdiction ?: "CH",
                    rfNeighbourhood = peer.rfNeighbourhood,
                    inviteLineage = peer.inviteLineage,
                    loopMetricsSampled = false,
                )
            }
            val path = pathSelector.select(profile = profile, candidates = candidates)
            val hops = when (path) {
                is AppResult.Failure -> {
                    lastBuildFail = "path ${path.message} mixes=${mixes.size}"
                    return null
                }
                is AppResult.Success -> path.value.hops
            }
            val selected = when {
                hops.size > SphinxLayer.HOPS -> hops.take(SphinxLayer.HOPS)
                hops.size < SphinxLayer.HOPS -> {
                    lastBuildFail = "hops ${hops.size} < ${SphinxLayer.HOPS}"
                    return null
                }
                else -> hops
            }
            val mixHops = selected.map { hop ->
                SphinxLayer.MixHop(
                    publicKey = hop.peer.mixPublicKey,
                    destinationHash = hop.peer.meshId.copyOf(SphinxLayer.DEST_LEN),
                    delayBucket = profile.sampleDelayBucket(),
                )
            }
            val routed = SphinxEgress.remapHops(mixHops, destMeshId)
            val wrapped = when (val r = sphinx.wrap(routed, lxmfWire)) {
                is AppResult.Failure -> {
                    lastBuildFail = "wrap ${r.message}"
                    return null
                }
                is AppResult.Success -> r.value
            }
            val sphinxPacket = sphinx.encode(wrapped)
            if (sphinxPacket.size != SphinxLayer.WIRE_LEN) {
                lastBuildFail = "wire ${sphinxPacket.size}"
                return null
            }
            return DummyPayload(
                destMeshId = destMeshId,
                sphinxPacket = sphinxPacket,
                profile = profile,
                lxmfWire = lxmfWire,
            )
        } finally {
            self.wipe()
        }
    }

    companion object {
        const val CREDITS_PER_SEND = 3
        const val CREDIT_CAP_MULT = 8
        const val CREDIT_TTL_MS = 15L * 60_000L
        const val DEFAULT_EMA_GAP_MS = 30_000L
        const val MIN_GAP_MS = 2_000L
        const val MAX_GAP_MS = 15L * 60_000L
        const val QUEUE_CAP = 32
        const val PAD_BUCKET_MIN = 32
        const val PAD_BUCKET_MAX = 96
        const val UNKNOWN_REGION = "UN"

        /** Infer LXMF pad bucket from a v2 sealed wire (version+eph+nonce+tag+padded). */
        internal fun padBucketForWire(wire: ByteArray): Int {
            val overhead = 1 + 32 + 12 + 16
            val padded = wire.size - overhead
            return when {
                padded <= 32 -> 32
                padded <= 64 -> 64
                else -> 96
            }
        }
    }
}

data class DummyPayload(
    val destMeshId: ByteArray,
    val sphinxPacket: ByteArray,
    val profile: RoutingProfile,
    internal val lxmfWire: ByteArray = ByteArray(0),
)
