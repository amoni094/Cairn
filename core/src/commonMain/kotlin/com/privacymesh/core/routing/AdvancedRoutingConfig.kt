package com.privacymesh.core.routing

/**
 * Top-level advanced routing configuration. Serialised to/from JSON in
 * platform preferences ([com.privacymesh.core.network.MeshPreferences]).
 * Immutable; create a new instance via [copy] to change settings.
 *
 * [globalExcludedBearers]: bearers excluded from ALL paths regardless of hop.
 *   AU is always excluded at the jurisdiction level; this is bearer-level.
 * [globalForcedEntryBearers]: if non-empty, the entry hop (hop 0) must use
 *   one of these bearer types. Useful for MAX_PRIVACY RF-first enforcement.
 * [globalForcedExitBearers]: if non-empty, the exit hop must use one of these.
 * [requireRouteApproval]: if true, PathSelector emits a [RouteProposal] via
 *   [PathSelector.routeProposalFlow] and waits for user approval before returning a path.
 *   Approval timeout is [approvalTimeoutMs]; on timeout the message is queued.
 * [routingTables]: per-destination static constraints. A matching table overrides
 *   global excluded/forced bearers for that destination (AU hard-reject still applies).
 * [maxHops]: global hop count override (1..[RoutingTable.MAX_HOPS]). Default 3.
 *
 * Safety hard-gates this object cannot disable: AU jurisdiction reject, minimum one
 * MIX_CAPABLE hop, SphinxLayer wrapping, ReplayCache, LxmfSealedEnvelope.
 */
data class AdvancedRoutingConfig(
    val globalExcludedBearers: Set<BearerType> = emptySet(),
    val globalForcedEntryBearers: Set<BearerType> = emptySet(),
    val globalForcedExitBearers: Set<BearerType> = emptySet(),
    val requireRouteApproval: Boolean = false,
    val approvalTimeoutMs: Long = DEFAULT_APPROVAL_TIMEOUT_MS,
    val routingTables: List<RoutingTable> = emptyList(),
    val maxHops: Int = DEFAULT_HOPS,
) {
    init {
        require(maxHops in 1..RoutingTable.MAX_HOPS)
        require(approvalTimeoutMs in MIN_TIMEOUT_MS..MAX_TIMEOUT_MS)
    }

    companion object {
        val DEFAULT = AdvancedRoutingConfig()
        const val DEFAULT_HOPS = 3
        const val DEFAULT_APPROVAL_TIMEOUT_MS = 30_000L
        const val MIN_TIMEOUT_MS = 5_000L
        const val MAX_TIMEOUT_MS = 300_000L
    }
}
