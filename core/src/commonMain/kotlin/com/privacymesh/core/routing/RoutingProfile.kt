package com.privacymesh.core.routing

/**
 * Global send/cover profile. SOS is a one-shot action, not a silent default.
 *
 * In-flight Sphinx packets keep the profile they were built under.
 */
enum class RoutingProfile {
    MAX_PRIVACY,
    BALANCED,
    INTERNET_DOWN_RELAY,
    SOS,
    ;

    /** Compellability weight in path scoring. Unused for SOS. */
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

    val usesCoverTraffic: Boolean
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
                    "relay sees your mesh ID and destination host:port. No Tor, no mix, " +
                    "no cover. Reachability tool, not an anonymity tool."
            SOS ->
                "Abandons all anonymity. Contacts Triple Zero (000) and nearby radios. " +
                    "False activation is a criminal offence."
        }
}
