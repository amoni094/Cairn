package com.privacymesh.core.network

import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.messaging.SphinxEgress
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.routing.RoutingProfileState
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicReference
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.math.ln
import kotlin.random.Random
import kotlinx.coroutines.delay

/**
 * Loopix-style cover traffic paced by [RoutingProfileState.effectiveCoverIntervalMs].
 *
 * Emits fixed-size Sphinx dummies on an exponential clock so a global
 * passive adversary cannot distinguish real sends from cover. Inner payload
 * is random with [InboundPacketHandler.COVER_MAGIC_0]/[COVER_MAGIC_1] so the
 * exit hop drops it in [InboundPacketHandler.deliverInner] with no log.
 *
 * When [RoutingProfile.coverIntervalMs] is 0 (SOS), the loop skips emit.
 */
@Singleton
class CoverTrafficEmitter @Inject constructor(
    private val tracker: MixCapableTracker,
    private val sphinx: SphinxLayer,
    private val reticulum: ReticulumBridge,
) {
    private val secureRandom = SecureRandom()
    private val state = AtomicReference(RoutingProfileState(RoutingProfile.MAX_PRIVACY))

    @Volatile
    internal var lastEmitted: ByteArray? = null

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
        state.set(RoutingProfileState(profile, batterySaverMode))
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
            if (state.get().effectiveCoverIntervalMs == 0L) continue
            runCatching { emitOnce() }
        }
    }

    internal suspend fun emitOnce(): ByteArray? {
        if (state.get().effectiveCoverIntervalMs == 0L) return null
        val mixes = tracker.mixSet()
        if (mixes.isEmpty()) return null
        val chosen = if (mixes.size >= SphinxLayer.HOPS) {
            mixes.shuffled().take(SphinxLayer.HOPS)
        } else {
            val one = mixes.random()
            List(SphinxLayer.HOPS) { one }
        }
        val mixHops = chosen.map { peer ->
            SphinxLayer.MixHop(
                publicKey = peer.mixPublicKey,
                destinationHash = peer.meshId.copyOf(SphinxLayer.DEST_LEN),
            )
        }
        val lastDest = chosen.last().meshId.copyOf(SphinxLayer.DEST_LEN)
        val routed = SphinxEgress.remapHops(mixHops, lastDest)
        val inner = ByteArray(SphinxLayer.DEST_COVERED_LEN)
        secureRandom.nextBytes(inner)
        inner[0] = InboundPacketHandler.COVER_MAGIC_0
        inner[1] = InboundPacketHandler.COVER_MAGIC_1
        val wrapped = sphinx.wrap(routed, inner)
        inner.fill(0)
        if (wrapped is AppResult.Failure) return null
        val wire = sphinx.encode((wrapped as AppResult.Success).value)
        val firstHop = chosen.first().meshId.copyOf(SphinxLayer.DEST_LEN)
        reticulum.send(firstHop, wire)
        lastEmitted = wire
        SecureLog.t(TAG) { "cover emitted" }
        return wire
    }

    private fun sampleFromProfile(): Long {
        val mean = state.get().effectiveCoverIntervalMs
        if (mean == 0L) return 0L
        return sampleExpDelayMs(mean.toDouble())
    }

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
