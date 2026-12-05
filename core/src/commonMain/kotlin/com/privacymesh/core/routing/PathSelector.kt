package com.privacymesh.core.routing

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.network.MixCapablePeer
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import java.security.SecureRandom
import kotlin.math.max

/**
 * Bearer-agnostic 3-hop path selection. No bearer is pinned to a hop slot.
 *
 * Hard rejects: shared RF neighbourhood, shared invite-lineage, loop-fail > 10%,
 * estimated RTT over the profile budget. Surviving paths are scored then sampled
 * uniformly from the top quartile — never the single best path.
 */
@Singleton
class PathSelector @Inject constructor(
    private val compellabilityScorer: CompellabilityScorer,
    private val diversityScorer: BearerDiversityScorer,
) {
    private val rng = SecureRandom()

    data class CandidateHop(
        val peer: MixCapablePeer,
        val inboundBearer: BearerType,
        val estimatedRttMs: Long,
        val loopFailRate: Double,
        val geographicRegion: String,
        val rfNeighbourhood: String,
        val inviteLineage: String,
    )

    data class SelectedPath(
        val hops: List<CandidateHop>,
        val score: Double,
        val profile: RoutingProfile,
    )

    /**
     * Select a path or queue. Never flush over a path that failed neighbourhood
     * or invite-lineage checks, regardless of queue age.
     */
    fun select(
        profile: RoutingProfile,
        candidates: List<CandidateHop>,
        minSurvivors: Int = if (profile == RoutingProfile.MAX_PRIVACY) 8 else 2,
    ): AppResult<SelectedPath> {
        if (profile != RoutingProfile.MAX_PRIVACY) {
            return AppResult.Failure("PathSelector is only used for MAX_PRIVACY mix paths")
        }
        val mixable = candidates.filter {
            it.peer.isMixCapable &&
                it.peer.interfaceIsRf &&
                !isAu(it.peer.jurisdiction) &&
                !isAu(it.geographicRegion)
        }
        if (mixable.size < 3) {
            return AppResult.Failure("Fewer than 3 MIX_CAPABLE RF peers; queue and retry")
        }
        val rttBudgetMs = 120_000L
        val surviving = mutableListOf<SelectedPath>()
        val n = mixable.size
        // Bounded enumeration: sample combinations rather than n^3 for large n.
        val attempts = max(64, n * 4)
        repeat(attempts) {
            val h1 = mixable[rng.nextInt(n)]
            val h2 = mixable[rng.nextInt(n)]
            val h3 = mixable[rng.nextInt(n)]
            if (h1.peer.meshId.contentEquals(h2.peer.meshId)) return@repeat
            if (h1.peer.meshId.contentEquals(h3.peer.meshId)) return@repeat
            if (h2.peer.meshId.contentEquals(h3.peer.meshId)) return@repeat
            val hops = listOf(h1, h2, h3)
            if (violatesHardConstraints(hops, rttBudgetMs)) return@repeat
            surviving += SelectedPath(hops, score(hops, profile), profile)
        }
        if (surviving.size < minSurvivors) {
            SecureLog.d("PathSelector") { "survivors=${surviving.size} < $minSurvivors; queue" }
            return AppResult.Failure("No diverse mix path yet. Message is queued.")
        }
        surviving.sortByDescending { it.score }
        val quartile = max(1, surviving.size / 4)
        val pick = surviving[rng.nextInt(quartile)]
        return AppResult.Success(pick)
    }

    private fun violatesHardConstraints(hops: List<CandidateHop>, rttBudgetMs: Long): Boolean {
        val neighbourhoods = hops.map { it.rfNeighbourhood }
        if (neighbourhoods.toSet().size != hops.size) return true
        val lineages = hops.map { it.inviteLineage }
        if (lineages.toSet().size != hops.size) return true
        if (hops.any { it.loopFailRate > 0.10 }) return true
        val rtt = hops.sumOf { it.estimatedRttMs }
        if (rtt > rttBudgetMs) return true
        // Same AU hard-reject as InternetRelayProtocol.pickNode (spec §14b).
        if (hops.any { isAu(it.peer.jurisdiction) || isAu(it.geographicRegion) }) return true
        return false
    }

    private fun isAu(code: String?): Boolean = code.equals("AU", ignoreCase = true)

    private fun score(hops: List<CandidateHop>, profile: RoutingProfile): Double {
        val links = hops.map { it.inboundBearer }
        val diversity = diversityScorer.score(links)
        val regions = hops.map { it.geographicRegion }.toSet().size
        val latencyPenalty = hops.sumOf { it.estimatedRttMs }.toDouble() / 10_000.0
        val loopPenalty = hops.sumOf { it.loopFailRate } * 4.0
        val compel = compellabilityScorer.penalty(links, profile.alpha)
        return diversity.uniqueBearers.toDouble() +
            diversity.transitions.toDouble() +
            regions.toDouble() -
            compel -
            latencyPenalty -
            loopPenalty
    }
}
