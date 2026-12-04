package com.privacymesh.core.routing

import javax.inject.Inject
import javax.inject.Singleton


/**
 * Sums per-link legal-compellability and scales by the profile alpha.
 */
@Singleton
class CompellabilityScorer @Inject constructor() {

    /**
     * Penalty term: SUM(compellability[link_i]) * alpha.
     * Higher is worse. Subtracted from the path score.
     */
    fun penalty(links: List<BearerType>, alpha: Double): Double {
        if (links.isEmpty()) return 0.0
        var sum = 0.0
        for (link in links) {
            sum += link.compellability
        }
        return sum * alpha
    }
}
