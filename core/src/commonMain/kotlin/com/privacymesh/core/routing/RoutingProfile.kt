package com.privacymesh.core.routing

import kotlin.math.ln
import kotlin.random.Random

/**
 * Global send/cover profile. Controls path selection, Sphinx wrapping,
 * cover traffic, and bearer preference.
 *
 * In-flight Sphinx packets keep the profile they were built under.
 */
enum class RoutingProfile {
    MAX_PRIVACY,
    BALANCED,
    INTERNET_DOWN_RELAY,
    SOS,
    ;

    /** Compellability weight in path scoring. */
    val alpha: Double
        get() = when (this) {
            MAX_PRIVACY -> 0.6
            BALANCED -> 0.1
            INTERNET_DOWN_RELAY -> 0.2
            SOS -> 0.0
        }

    /** Mix hops. Null means mix layer is off. */
    val mixHops: Int?
        get() = when (this) {
            MAX_PRIVACY -> 3
            BALANCED -> null
            INTERNET_DOWN_RELAY -> null
            SOS -> null
        }

    val loopixMu: Double
        get() = when (this) {
            MAX_PRIVACY -> 0.2
            else -> 0.0
        }

    /**
     * Minimum distinct MIX_CAPABLE nodes before this profile may send.
     * Path count (MIN_SURVIVORS_*) is not a substitute for node-set size.
     */
    val minMixSetSize: Int
        get() = when (this) {
            SOS -> 1
            BALANCED -> 3
            INTERNET_DOWN_RELAY -> 5
            MAX_PRIVACY -> 20
        }

    /** Mean Poisson interval for cover traffic in ms. 0 = no cover. */
    val coverIntervalMs: Long
        get() = when (this) {
            SOS -> 0L
            INTERNET_DOWN_RELAY -> 10_000L
            BALANCED -> 5_000L
            MAX_PRIVACY -> MIX_EMIT_INTERVAL_MS
        }

    /** Mix-relay cover rate: independent of the user's UI profile. */
    val mixEmitIntervalMs: Long
        get() = MIX_EMIT_INTERVAL_MS

    /**
     * Mean interval after battery-saver (half the rate when true).
     * SOS stays 0 — never emit cover in emergency mode.
     */
    fun effectiveCoverIntervalMs(batterySaverMode: Boolean = false): Long =
        if (batterySaverMode) coverIntervalMs * 2 else coverIntervalMs

    /**
     * Exponential Loopix mix delay mapped onto 0-255 buckets of 500ms.
     * Mean = 1/loopixMu seconds. [loopixMu] <= 0 disables delay (bucket 0).
     */
    fun sampleDelayBucket(): Int {
        if (loopixMu <= 0.0) return 0
        val meanMs = (1.0 / loopixMu) * 1000.0
        val sampleMs = -meanMs * ln(Random.nextDouble().coerceAtLeast(1e-9))
        return (sampleMs / 500.0).toInt().coerceIn(0, 255)
    }

    /** bucket 0 = no delay; 1-255 = 500ms steps, capped at 30s. */
    fun delayMsForBucket(bucket: Int): Long {
        if (bucket <= 0) return 0L
        return (bucket.toLong() * 500L).coerceAtMost(30_000L)
    }

    val usesCoverTraffic: Boolean
        get() = coverIntervalMs > 0L

    val usesSphinx: Boolean
        get() = this == MAX_PRIVACY

    val allowsTorBearer: Boolean
        get() = this == MAX_PRIVACY || this == BALANCED

    val displayName: String
        get() = when (this) {
            MAX_PRIVACY -> "Max Privacy"
            BALANCED -> "Balanced"
            INTERNET_DOWN_RELAY -> "Internet-down relay"
            SOS -> "SOS"
        }

    val securitySummary: String
        get() = when (this) {
            MAX_PRIVACY ->
                "Protects local RF unlinkability, positional-bearer inference, and " +
                    "AU-WAN bias (alpha=0.6). Does not claim GPA anonymity below ~20 " +
                    "honest MIX_CAPABLE nodes, TOLA on the APK channel, or ISP " +
                    "correlation on a WAN first hop with no RF path."
            BALANCED ->
                "Protects message content (sealed LXMF). Does not protect network " +
                    "metadata. Your ISP can see that you use this app. Split-tunnel: " +
                    "only traffic you send through the mesh uses the mesh."
            INTERNET_DOWN_RELAY ->
                "Protects against local WAN outage or censorship. The INTERNET_CAPABLE " +
                    "relay sees your mesh ID and destination host:port. No Tor, no mix. " +
                    "Reachability tool, not an anonymity tool."
            SOS ->
                "Emergency mode. No mix, no cover traffic, battery first. Reachability " +
                    "only — not an anonymity tool."
        }

    /**
     * Optional HTTP rendezvous base URL (e.g. `https://rendezvous.example`).
     * Null disables WAN peer bootstrap. Shared across all profile constants.
     */
    var rendezvousUrl: String?
        get() = Companion.rendezvousUrl
        set(value) {
            Companion.rendezvousUrl = value
        }

    companion object {
        /** Cover mean used by mix relays regardless of UI profile. */
        const val MIX_EMIT_INTERVAL_MS = 2_000L
        var rendezvousUrl: String? = null
    }
}

/**
 * Live routing knobs that are not persisted as part of the [RoutingProfile] enum.
 * [copy] is used by platform power-save listeners.
 */
data class RoutingProfileState(
    val profile: RoutingProfile,
    val batterySaverMode: Boolean = false,
    val isMixRelay: Boolean = false,
) {
    val coverIntervalMs: Long get() = profile.coverIntervalMs
    val effectiveCoverIntervalMs: Long
        get() = profile.effectiveCoverIntervalMs(batterySaverMode)

    /**
     * Interval the cover emitter actually samples. Mix relays always use
     * [RoutingProfile.MIX_EMIT_INTERVAL_MS] so emission rate does not leak
     * the user's UI profile. Non-relays keep per-profile [coverIntervalMs].
     * SOS never emits cover.
     */
    fun emitIntervalMs(): Long {
        if (profile == RoutingProfile.SOS) return 0L
        val mean = if (isMixRelay) RoutingProfile.MIX_EMIT_INTERVAL_MS else profile.coverIntervalMs
        if (mean == 0L) return 0L
        return if (batterySaverMode) mean * 2 else mean
    }
}
