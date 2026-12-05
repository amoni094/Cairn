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
    ;

    /** Compellability weight in path scoring. */
    val alpha: Double
        get() = when (this) {
            MAX_PRIVACY -> 0.6
            BALANCED -> 0.1
            INTERNET_DOWN_RELAY -> 0.2
        }

    /** Mix hops. Null means mix layer is off. */
    val mixHops: Int?
        get() = when (this) {
            MAX_PRIVACY -> 3
            BALANCED -> null
            INTERNET_DOWN_RELAY -> null
        }

    val loopixMu: Double
        get() = when (this) {
            MAX_PRIVACY -> 0.2
            else -> 0.0
        }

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
        // TODO: cover traffic emitter — required for mix anonymity against GPA; see Loopix paper § 4.3
        get() = this == MAX_PRIVACY

    val usesSphinx: Boolean
        get() = this == MAX_PRIVACY

    val allowsTorBearer: Boolean
        get() = this == MAX_PRIVACY || this == BALANCED

    val displayName: String
        get() = when (this) {
            MAX_PRIVACY -> "Max Privacy"
            BALANCED -> "Balanced"
            INTERNET_DOWN_RELAY -> "Internet-down relay"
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
                    "relay sees your mesh ID and destination host:port. No Tor, no mix, " +
                    "no cover. Reachability tool, not an anonymity tool."
        }
}
