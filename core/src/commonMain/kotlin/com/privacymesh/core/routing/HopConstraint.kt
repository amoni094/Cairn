package com.privacymesh.core.routing

/**
 * Per-hop bearer and cipher constraint. Applied by [PathSelector] when building
 * a MAX_PRIVACY or destination-specific path. Null fields mean 'no constraint on this hop'.
 *
 * Hop indices are 0-based: hop 0 = entry (sender → first mix),
 * hop N-1 = exit (last mix → recipient).
 *
 * Security invariant: even with constraints applied, the path must still pass
 * SphinxLayer wrapping and ReplayCache checking. HopConstraint only affects
 * which peer is selected for a given hop position, not the cryptographic layer.
 *
 * AU in [requiredJurisdictions] is silently ignored by PathSelector; AU remains
 * excluded on every hop regardless of this object.
 */
data class HopConstraint(
    val hopIndex: Int,
    val requiredBearerTypes: Set<BearerType>? = null,
    val excludedBearerTypes: Set<BearerType>? = null,
    val requiredJurisdictions: Set<String>? = null,
    val excludedJurisdictions: Set<String>? = null,
    val cipherSuite: HopCipherSuite? = null,
)
