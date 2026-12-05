package com.privacymesh.core.routing

import kotlinx.coroutines.CompletableDeferred

/**
 * A proposed Sphinx path awaiting user approval.
 *
 * [hops] shows bearer type and jurisdiction for each hop — deliberately omits
 * peer mesh IDs, relay public keys, and IP addresses to prevent traffic
 * correlation by the user or by screen-capture malware.
 *
 * [approval] is completed by the UI: approval.complete(true) = send,
 * approval.complete(false) = queue for later.
 *
 * PathSelector cancels this proposal (and queues the message) if the
 * [AdvancedRoutingConfig.approvalTimeoutMs] elapses before the UI responds.
 */
data class RouteProposal(
    val messageId: Long,
    val hops: List<HopSummary>,
    val approval: CompletableDeferred<Boolean>,
) {
    /**
     * Display-only hop. Never include mesh IDs, keys, or addresses.
     *
     * [jurisdiction] is an ISO 3166-1 alpha-2 code or null (UI shows "Unknown").
     * [compellabilityScore] is 0.0 best, 1.0 worst.
     */
    data class HopSummary(
        val hopIndex: Int,
        val bearerType: BearerType,
        val jurisdiction: String?,
        val compellabilityScore: Double,
    )
}
