package com.privacymesh.core.network

import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.messaging.DraftQueue
import com.privacymesh.core.messaging.SphinxEgress
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.routing.RoutingProfileState
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import java.security.SecureRandom
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicReference
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.math.ln
import kotlin.random.Random
import kotlinx.coroutines.delay

/**
 * Loopix-style cover traffic paced by [RoutingProfileState.emitIntervalMs].
 *
 * This emitter is the CLOCK: every Poisson tick either sends a queued real
 * packet (decoy-coupled slotting) or a dummy cover packet. Real sends never
 * add extra bursts on top of the cover process.
 *
 * Mix relays always sample [RoutingProfile.MIX_EMIT_INTERVAL_MS] so the
 * emission rate does not leak the user's UI profile. Non-relays use
 * per-profile [RoutingProfile.coverIntervalMs]. Dummy inner payload is random
 * with [InboundPacketHandler.COVER_MAGIC_0]/[COVER_MAGIC_1] so the exit
 * hop drops it in [InboundPacketHandler.deliverInner] with no log.
 *
 * When the sampled interval is 0 (SOS), the loop skips emit.
 */
@Singleton
class CoverTrafficEmitter @Inject constructor(
    private val tracker: MixCapableTracker,
    private val sphinx: SphinxLayer,
    private val reticulum: ReticulumBridge,
    private val draftQueue: DraftQueue? = null,
    private val dummyPartner: DummyPartnerEmitter? = null,
) {

    private val secureRandom = SecureRandom()
    private val state = AtomicReference(RoutingProfileState(RoutingProfile.MAX_PRIVACY))
    private val pendingReal = ArrayDeque<ByteArray>()

    @Volatile
    internal var lastEmitted: ByteArray? = null

    /** Cover=true, real=false. Test hook; null in production. */
    internal var recordEmits: MutableList<Boolean>? = null

    /** Innermost payload of the last emit (LXMF `0xA2` or COVER_MAGIC). Test hook. */
    @Volatile
    internal var lastEmittedInner: ByteArray? = null

    /** Test hook for Loopix slot priority: real > dummy LXMF > COVER_MAGIC. */
    internal enum class EmitKind { REAL, DUMMY_LXMF, COVER }

    @Volatile
    internal var lastKind: EmitKind? = null

    /** Test hook; production samples Exp([RoutingProfileState.effectiveCoverIntervalMs]). */
    internal var delaySampler: () -> Long = { sampleFromProfile() }

    /**
     * Atomically replace the profile used for interval sampling.
     * Power-save listeners should [RoutingProfileState.copy] `batterySaverMode`.
     */
    fun updateProfile(profile: RoutingProfileState) {
        state.set(profile)
    }

    fun updateProfile(profile: RoutingProfile, batterySaverMode: Boolean = state.get().batterySaverMode) {
        val cur = state.get()
        state.set(cur.copy(profile = profile, batterySaverMode = batterySaverMode))
    }

    internal fun currentState(): RoutingProfileState = state.get()

    suspend fun runForever() {
        while (true) {
            val wait = delaySampler()
            if (wait <= 0L) {
                delay(IDLE_POLL_MS)
                continue
            }
            delay(wait.coerceAtLeast(1L))
            if (state.get().emitIntervalMs() == 0L) continue
            runCatching { emitOnce() }
        }
    }

    internal suspend fun emitOnce(): ByteArray? {
        if (state.get().emitIntervalMs() == 0L) return null
        takePendingReal()?.let { real ->
            val dest = tracker.mixSet().firstOrNull()?.meshId?.copyOf(SphinxLayer.DEST_LEN)
                ?: ByteArray(SphinxLayer.DEST_LEN)
            reticulum.send(dest, real)
            lastEmitted = real
            lastEmittedInner = null
            lastKind = EmitKind.REAL
            recordEmits?.add(false)
            return real
        }
        draftQueue?.peekNext()?.let {
            val slotted = draftQueue.sendNextSlotted()
            if (slotted != null) {
                lastEmitted = slotted
                lastEmittedInner = null
                lastKind = EmitKind.REAL
                recordEmits?.add(false)
                return slotted
            }
        }
        dummyPartner?.pollReady()?.let { dummy ->
            val dest = dummy.destMeshId.copyOf(SphinxLayer.DEST_LEN)
            reticulum.send(dest, dummy.sphinxPacket)
            lastEmitted = dummy.sphinxPacket
            lastEmittedInner = dummy.lxmfWire
            lastKind = EmitKind.DUMMY_LXMF
            recordEmits?.add(true)
            return dummy.sphinxPacket
        }
        val mixes = tracker.mixSet().distinctBy { meshKey(it.meshId) }
        if (mixes.size < SphinxLayer.HOPS) {
            SecureLog.d(TAG) { "cover skip: distinct mixes ${mixes.size} < ${SphinxLayer.HOPS}" }
            return null
        }
        val chosen = mixes.shuffled().take(SphinxLayer.HOPS)
        val mixHops = chosen.map { peer ->
            SphinxLayer.MixHop(
                publicKey = peer.mixPublicKey,
                destinationHash = peer.meshId.copyOf(SphinxLayer.DEST_LEN),
                delayBucket = state.get().profile.sampleDelayBucket(),
            )
        }
        val lastDest = chosen.last().meshId.copyOf(SphinxLayer.DEST_LEN)
        val routed = SphinxEgress.remapHops(mixHops, lastDest)
        val inner = ByteArray(SphinxLayer.DEST_COVERED_LEN)
        secureRandom.nextBytes(inner)
        inner[0] = InboundPacketHandler.COVER_MAGIC_0
        inner[1] = InboundPacketHandler.COVER_MAGIC_1
        val innerCopy = inner.copyOf()
        val wrapped = sphinx.wrap(routed, inner)
        inner.fill(0)
        if (wrapped is AppResult.Failure) return null
        val wire = sphinx.encode((wrapped as AppResult.Success).value)
        val firstHop = chosen.first().meshId.copyOf(SphinxLayer.DEST_LEN)
        reticulum.send(firstHop, wire)
        lastEmitted = wire
        lastEmittedInner = innerCopy
        lastKind = EmitKind.COVER
        recordEmits?.add(true)
        SecureLog.t(TAG) { "cover emitted" }
        return wire
    }

    /** Test hook: a pre-wrapped real packet that occupies the next cover slot. */
    internal fun offerReal(wire: ByteArray) {
        synchronized(pendingReal) { pendingReal.addLast(wire.copyOf()) }
    }

    internal fun peekNext(): ByteArray? {
        synchronized(pendingReal) { pendingReal.firstOrNull()?.let { return it } }
        return null
    }

    private fun takePendingReal(): ByteArray? {
        synchronized(pendingReal) {
            return if (pendingReal.isNotEmpty()) pendingReal.removeFirst() else null
        }
    }

    private fun sampleFromProfile(): Long {
        val mean = state.get().emitIntervalMs()
        if (mean == 0L) return 0L
        return sampleExpDelayMs(mean.toDouble())
    }

    private fun meshKey(id: ByteArray): String =
        id.joinToString("") { b -> "%02x".format(b) }

    companion object {
        const val TAG = "CoverTraffic"
        const val MEAN_DELAY_MS = 5000.0
        const val IDLE_POLL_MS = 1_000L

        /** Exp(mean) sample: `-ln(U) * mean`. */
        internal fun sampleExpDelayMs(meanMs: Double, rng: Random = Random.Default): Long {
            var u = rng.nextDouble()
            while (u <= 0.0) u = rng.nextDouble()
            return (-ln(u) * meanMs).toLong().coerceAtLeast(1L)
        }
    }
}
