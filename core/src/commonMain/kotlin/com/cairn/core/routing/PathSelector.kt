package com.cairn.core.routing

import com.cairn.core.network.MeshPreferences
import com.cairn.core.network.MixCapablePeer
import com.cairn.core.network.MixCapableTracker
import com.cairn.core.util.AppResult
import com.cairn.core.util.SecureLog
import java.security.SecureRandom
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.math.max
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Bearer-agnostic mix path selection. No bearer is pinned to a hop slot unless
 * [AdvancedRoutingConfig] forces or excludes modalities.
 *
 * Hard rejects (cannot be disabled by config): AU jurisdiction on every hop,
 * shared RF neighbourhood, shared invite-lineage, loop-fail above threshold,
 * estimated RTT over the profile budget, non-MIX_CAPABLE peers, zero-hop paths.
 *
 * Surviving paths are scored then sampled uniformly from the top quartile —
 * never the single best path.
 *
 * [AdvancedRoutingConfig.DEFAULT] produces the same selection behaviour as the
 * pre-config PathSelector (3 mix hops, RF mix-capable, AU-free, no approval).
 */
@Singleton
class PathSelector @Inject constructor(
    private val compellabilityScorer: CompellabilityScorer,
    private val diversityScorer: BearerDiversityScorer,
    private val preferences: MeshPreferences,
    private val config: AdvancedRoutingConfig = AdvancedRoutingConfig.DEFAULT,
) {
    private val rng = SecureRandom()
    private val _routeProposalFlow = MutableSharedFlow<RouteProposal>(
        extraBufferCapacity = PROPOSAL_BUFFER,
    )

    /** Live route-approval stream. UI must not display mesh IDs, keys, or IPs. */
    val routeProposalFlow: SharedFlow<RouteProposal> = _routeProposalFlow.asSharedFlow()

    data class CandidateHop(
        val peer: MixCapablePeer,
        val inboundBearer: BearerType,
        val estimatedRttMs: Long,
        val loopFailRate: Double,
        val geographicRegion: String,
        val rfNeighbourhood: String?,
        val inviteLineage: String?,
        /** False unless [LoopProbeTracker.hasSamplesFor] this hop's meshId; skip loop/RTT hard-rejects. */
        val loopMetricsSampled: Boolean = true,
    )

    data class SelectedPath(
        val hops: List<CandidateHop>,
        val score: Double,
        val profile: RoutingProfile,
        val hopCipherSuites: List<HopCipherSuite> = emptyList(),
    )

    /**
     * Select a path or queue. Never flush over a path that failed neighbourhood,
     * invite-lineage, AU, or mix-capable checks, regardless of queue age.
     *
     * Hop count follows [AdvancedRoutingConfig.maxHops] / destination table and
     * may differ from [com.cairn.core.crypto.SphinxLayer.HOPS]. Callers
     * that wrap Sphinx (DraftQueue) must coerce or fail the draft.
     *
     * When [AdvancedRoutingConfig.requireRouteApproval] is true, emits a
     * [RouteProposal] and suspends until the UI completes [RouteProposal.approval]
     * or [AdvancedRoutingConfig.approvalTimeoutMs] elapses.
     *
     * @param destinationMeshId 16-byte peer id used to look up [RoutingTable] entries;
     *   null skips table lookup.
     * @param messageId outbound message row id shown on the approval dialog.
     * @param configOverride test/hook override; production passes null and reads prefs.
     */
    suspend fun select(
        profile: RoutingProfile,
        candidates: List<CandidateHop>,
        destinationMeshId: ByteArray? = null,
        messageId: Long = 0L,
        minSurvivors: Int = if (profile == RoutingProfile.MAX_PRIVACY) {
            MIN_SURVIVORS_MAX_PRIVACY
        } else {
            MIN_SURVIVORS_OTHER
        },
        configOverride: AdvancedRoutingConfig? = null,
    ): AppResult<SelectedPath> {
        if (profile != RoutingProfile.MAX_PRIVACY) {
            return AppResult.Failure("PathSelector is only used for MAX_PRIVACY mix paths")
        }
        val active = configOverride ?: runCatching { preferences.advancedRoutingConfig() }
            .getOrDefault(config)
        val table = matchingTable(active, destinationMeshId)
        val hopCount = (table?.hopCount ?: active.maxHops).coerceIn(1, RoutingTable.MAX_HOPS)
        val mixable = candidates.filter { hop ->
            MixCapableTracker.mixEligible(hop.peer) &&
                hop.peer.isMixCapable &&
                hop.peer.interfaceIsRf &&
                hopAllowedJurisdiction(profile, hop)
        }
        val mixSet = mixable.distinctBy { meshKey(it.peer.meshId) }
        if (profile.minMixSetSize > hopCount && mixSet.size < profile.minMixSetSize) {
            SecureLog.d("PathSelector") {
                "Mix set too small: ${mixSet.size} < ${profile.minMixSetSize}, queuing"
            }
            return AppResult.Failure(
                "Mix set too small: ${mixSet.size} < ${profile.minMixSetSize}, queuing",
            )
        }
        if (mixSet.size < hopCount) {
            return AppResult.Failure("Fewer than $hopCount MIX_CAPABLE RF peers; queue and retry")
        }
        val pools = ArrayList<List<CandidateHop>>(hopCount)
        for (i in 0 until hopCount) {
            val filtered = filterHop(i, hopCount, mixable, active, table, profile)
            if (filtered.isEmpty()) {
                return AppResult.Failure("no peers satisfy hop $i constraints — message queued")
            }
            pools += filtered
        }
        val surviving = mutableListOf<SelectedPath>()
        val nMax = pools.maxOf { it.size }
        val attempts = max(MIN_ENUMERATION_ATTEMPTS, nMax * ENUMERATION_FACTOR)
        repeat(attempts) {
            val hops = sampleDistinctHops(pools, hopCount) ?: return@repeat
            if (violatesHardConstraints(hops, RTT_BUDGET_MS)) return@repeat
            surviving += SelectedPath(hops, score(hops, profile), profile, cipherSuitesFor(table, hopCount))
        }
        val requiredSurvivors = if (hopCount == 1) MIN_SURVIVORS_SINGLE_HOP else minSurvivors
        if (surviving.size < requiredSurvivors) {
            SecureLog.d("PathSelector") { "survivors=${surviving.size} < $requiredSurvivors; queue" }
            return AppResult.Failure("No diverse mix path yet. Message is queued.")
        }
        surviving.sortByDescending { it.score }
        val quartile = max(1, surviving.size / QUARTILE_DIVISOR)
        val pick = surviving[rng.nextInt(quartile)]
        if (!active.requireRouteApproval) {
            return AppResult.Success(pick)
        }
        return awaitApproval(pick, messageId, active.approvalTimeoutMs)
    }

    private suspend fun awaitApproval(
        pick: SelectedPath,
        messageId: Long,
        timeoutMs: Long,
    ): AppResult<SelectedPath> {
        val proposal = RouteProposal(
            messageId = messageId,
            hops = pick.hops.mapIndexed { index, hop ->
                RouteProposal.HopSummary(
                    hopIndex = index,
                    bearerType = hop.inboundBearer,
                    jurisdiction = hop.peer.jurisdiction ?: hop.geographicRegion,
                    compellabilityScore = hop.inboundBearer.compellability,
                )
            },
            approval = CompletableDeferred(),
        )
        // tryEmit drops silently when buffer is full — wrap in a timeout so a
        // buffer-full scenario (no active subscriber) fails closed within approvalTimeoutMs
        // rather than suspending indefinitely on emit().
        val emitted = withTimeoutOrNull(timeoutMs) { _routeProposalFlow.emit(proposal); true } ?: false
        if (!emitted) {
            proposal.approval.cancel()
            return AppResult.Failure(FAILURE_ROUTE_REJECTED)
        }
        val approved = withTimeoutOrNull(timeoutMs) {
            proposal.approval.await()
        }
        if (approved != true) {
            if (proposal.approval.isActive) {
                proposal.approval.cancel()
            }
            return AppResult.Failure(FAILURE_ROUTE_REJECTED)
        }
        return AppResult.Success(pick)
    }

    private fun matchingTable(
        active: AdvancedRoutingConfig,
        destinationMeshId: ByteArray?,
    ): RoutingTable? {
        if (destinationMeshId == null || destinationMeshId.size != RoutingTable.MESH_ID_LEN) {
            return null
        }
        return active.routingTables.firstOrNull { table ->
            table.destinationMeshId.contentEquals(destinationMeshId)
        }
    }

    /**
     * Per-hop candidate filter. AU is always excluded, including when the user
     * lists AU in [HopConstraint.requiredJurisdictions] (that entry is ignored).
     *
     * A destination [RoutingTable] overrides global excluded/forced bearers.
     * Safety hard-gates (AU, MIX_CAPABLE, RF for MAX_PRIVACY) still apply.
     */
    private fun filterHop(
        hopIndex: Int,
        hopCount: Int,
        pool: List<CandidateHop>,
        active: AdvancedRoutingConfig,
        table: RoutingTable?,
        profile: RoutingProfile,
    ): List<CandidateHop> {
        val constraint = table?.hopConstraints?.firstOrNull { it.hopIndex == hopIndex }
            ?: table?.hopConstraints?.getOrNull(hopIndex)
        val useTable = table != null
        return pool.filter { hop -> hopAllowed(hop, hopIndex, hopCount, active, constraint, useTable, profile) }
    }

    private fun hopAllowed(
        hop: CandidateHop,
        hopIndex: Int,
        hopCount: Int,
        active: AdvancedRoutingConfig,
        constraint: HopConstraint?,
        useTable: Boolean,
        profile: RoutingProfile,
    ): Boolean {
        if (!hopAllowedJurisdiction(profile, hop)) return false
        if (hop.inboundBearer == BearerType.TOR_AU) return false
        if (!useTable && !globalBearerAllowed(hop.inboundBearer, hopIndex, hopCount, active)) return false
        if (constraint != null && !constraintAllows(hop, constraint)) return false
        return true
    }

    private fun globalBearerAllowed(
        bearer: BearerType,
        hopIndex: Int,
        hopCount: Int,
        active: AdvancedRoutingConfig,
    ): Boolean {
        if (bearer in active.globalExcludedBearers) return false
        if (hopIndex == 0 &&
            active.globalForcedEntryBearers.isNotEmpty() &&
            bearer !in active.globalForcedEntryBearers
        ) {
            return false
        }
        if (hopIndex == hopCount - 1 &&
            active.globalForcedExitBearers.isNotEmpty() &&
            bearer !in active.globalForcedExitBearers
        ) {
            return false
        }
        return true
    }

    private fun constraintAllows(hop: CandidateHop, constraint: HopConstraint): Boolean {
        val bearer = hop.inboundBearer
        val requiredB = constraint.requiredBearerTypes
        if (!requiredB.isNullOrEmpty() && bearer !in requiredB) return false
        val excludedB = constraint.excludedBearerTypes
        if (!excludedB.isNullOrEmpty() && bearer in excludedB) return false
        val requiredJ = constraint.requiredJurisdictions
            ?.filterNot { isAu(it) }
            ?.map { it.uppercase() }
            ?.toSet()
            .orEmpty()
        val code = (hop.peer.jurisdiction ?: hop.geographicRegion).uppercase()
        if (requiredJ.isNotEmpty() && code !in requiredJ) return false
        val excludedJ = (constraint.excludedJurisdictions ?: emptySet())
            .map { it.uppercase() }
            .toSet()
        return code !in excludedJ
    }

    private fun sampleDistinctHops(
        pools: List<List<CandidateHop>>,
        hopCount: Int,
    ): List<CandidateHop>? {
        val hops = ArrayList<CandidateHop>(hopCount)
        for (i in 0 until hopCount) {
            val pool = pools[i]
            val pick = pool[rng.nextInt(pool.size)]
            if (hops.any { it.peer.meshId.contentEquals(pick.peer.meshId) }) return null
            hops += pick
        }
        return hops
    }

    private fun cipherSuitesFor(table: RoutingTable?, hopCount: Int): List<HopCipherSuite> =
        List(hopCount) { i ->
            table?.hopConstraints?.getOrNull(i)?.cipherSuite ?: HopCipherSuite.DEFAULT
        }

    private fun violatesHardConstraints(hops: List<CandidateHop>, rttBudgetMs: Long): Boolean {
        // Unknown (null/blank) is not a diversity claim: skip uniqueness for those
        // hops, reject only when *known* values collide.
        val knownNeighbourhoods = hops.mapNotNull { it.rfNeighbourhood?.takeIf { n -> n.isNotBlank() } }
        if (knownNeighbourhoods.toSet().size != knownNeighbourhoods.size) return true
        val knownLineages = hops.mapNotNull { it.inviteLineage?.takeIf { n -> n.isNotBlank() } }
        if (knownLineages.toSet().size != knownLineages.size) return true
        val sampled = hops.filter { it.loopMetricsSampled }
        if (sampled.any { it.loopFailRate > LOOP_FAIL_MAX }) return true
        if (sampled.isNotEmpty()) {
            val rtt = sampled.sumOf { it.estimatedRttMs }
            if (rtt > rttBudgetMs) return true
        }
        // AU hard-reject on ALL hops, not just the exit. Immutable vs user config.
        if (hops.any { isAu(it.peer.jurisdiction) || isAu(it.geographicRegion) }) return true
        if (hops.any { !it.peer.isMixCapable }) return true
        return false
    }

    private fun hopAllowedJurisdiction(profile: RoutingProfile, hop: CandidateHop): Boolean {
        val jurisdiction = hop.peer.jurisdiction
        if (profile == RoutingProfile.MAX_PRIVACY && jurisdiction.isNullOrBlank()) {
            return MixCapableTracker.isRf(hop.peer)
        }
        return !isAu(jurisdiction) && !isAu(hop.geographicRegion)
    }

    private fun meshKey(id: ByteArray): String =
        id.joinToString("") { b -> "%02x".format(b) }

    private fun isAu(code: String?): Boolean {
        val c = code?.uppercase() ?: return false
        return c == "AU" || c.startsWith("AU-") || c == "AUS" || c in AU_EXTERNAL_TERRITORIES
    }

    private fun score(hops: List<CandidateHop>, profile: RoutingProfile): Double {
        val links = hops.map { it.inboundBearer }
        val diversity = diversityScorer.score(links)
        val regions = hops.map { it.geographicRegion }.toSet().size
        val latencyPenalty = hops.filter { it.loopMetricsSampled }
            .sumOf { it.estimatedRttMs }.toDouble() / LATENCY_DIVISOR
        val loopPenalty = hops.filter { it.loopMetricsSampled }
            .sumOf { it.loopFailRate } * LOOP_PENALTY_WEIGHT
        val compel = compellabilityScorer.penalty(links, profile.alpha)
        val unknownDiversity = hops.count { it.rfNeighbourhood.isNullOrBlank() } +
            hops.count { it.inviteLineage.isNullOrBlank() }
        return diversity.uniqueBearers.toDouble() +
            diversity.transitions.toDouble() +
            regions.toDouble() -
            compel -
            latencyPenalty -
            loopPenalty -
            unknownDiversity * UNKNOWN_DIVERSITY_PENALTY
    }

    companion object {
        const val RTT_BUDGET_MS = 120_000L
        const val LOOP_FAIL_MAX = 0.10
        const val MIN_ENUMERATION_ATTEMPTS = 64
        const val ENUMERATION_FACTOR = 4
        const val MIN_SURVIVORS_MAX_PRIVACY = 8
        const val MIN_SURVIVORS_OTHER = 2
        const val MIN_SURVIVORS_SINGLE_HOP = 1
        const val QUARTILE_DIVISOR = 4
        const val LATENCY_DIVISOR = 10_000.0
        const val LOOP_PENALTY_WEIGHT = 4.0
        const val UNKNOWN_DIVERSITY_PENALTY = 1.0
        const val PROPOSAL_BUFFER = 8
        const val HARD_REJECT_JURISDICTION = "AU"
        private val AU_EXTERNAL_TERRITORIES = setOf("CX", "CC", "NF", "HM")
        const val FAILURE_ROUTE_REJECTED = "route rejected or timed out — message queued"
    }
}

fun MixCapablePeer.toCandidate(
    rttP99Ms: Long,
    loopFailRate: Double,
    sampled: Boolean,
): PathSelector.CandidateHop = PathSelector.CandidateHop(
    peer = this,
    inboundBearer = inboundBearer,
    estimatedRttMs = rttP99Ms,
    loopFailRate = loopFailRate,
    geographicRegion = jurisdiction ?: "UN",
    rfNeighbourhood = rfNeighbourhood,
    inviteLineage = inviteLineage,
    loopMetricsSampled = sampled,
)
