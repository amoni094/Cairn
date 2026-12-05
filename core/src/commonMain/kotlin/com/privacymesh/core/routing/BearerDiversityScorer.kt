package com.privacymesh.core.routing

import javax.inject.Inject
import javax.inject.Singleton

/**
 * Bearer diversity is a quality metric, not a positional assignment.
 * Consecutive same-bearer links are allowed (LoRa-only paths are valid).
 */
@Singleton
class BearerDiversityScorer @Inject constructor() {

    data class Diversity(
        val uniqueBearers: Int,
        val transitions: Int,
    )

    fun score(links: List<BearerType>): Diversity {
        if (links.isEmpty()) return Diversity(0, 0)
        return Diversity(
            uniqueBearers = links.toSet().size,
            transitions = links.zipWithNext().count { (a, b) -> a != b },
        )
    }
}
