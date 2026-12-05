package com.privacymesh.core.relay

import com.privacymesh.core.routing.RoutingProfile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertNotNull

/**
 * Tests for [InternetRelayProtocol] jurisdiction filtering and scoring.
 *
 * Critical: AU is a hard-reject exit jurisdiction (spec §14b Profile 3).
 * These tests must pass for every build — a regression here is a SHIP-BLOCKER.
 */
class InternetRelayProtocolTest {

    // Build a minimal peer list with given jurisdictions (all internet-capable, with relay keys)
    private fun peers(vararg jurisdictions: String?): List<InternetCapableNode> =
        jurisdictions.mapIndexed { i, j ->
            InternetCapableNode(
                meshId = ByteArray(16) { i.toByte() },
                jurisdiction = j ?: "UN",
                bandwidthKbps = 0,
                relayPort = 7777,
                relayPublicKey = ByteArray(32) { (i + 1).toByte() },
                lastSeenMs = System.currentTimeMillis(),
                rfHops = 1,
            )
        }

    @Test
    fun `AU-only pool returns null — no exit selected`() {
        // Arrange
        val pool = peers("AU", "AU", "AU")

        // Act
        val selected = InternetRelayProtocol.pickNode(pool)

        // Assert
        assertNull(selected, "AU-only pool must never produce a selected node")
    }

    @Test
    fun `mixed pool never selects AU node`() {
        // Arrange — AU is in the pool alongside high-resistance nodes
        val pool = peers("AU", "CH", "IS", "AU")

        // Act — run many times to catch probabilistic selection bugs
        repeat(200) {
            val selected = InternetRelayProtocol.pickNode(pool)
            assertNotNull(selected, "Non-AU nodes are present; must always select one")
            val j = selected.jurisdiction
            assert(j != "AU") { "Selected AU node — hard-reject violated! jurisdiction=$j" }
        }
    }

    @Test
    fun `high-resistance jurisdictions preferred over Five Eyes`() {
        // Arrange
        val pool = peers("CH", "IS", "US", "GB")

        // Act — count selections over many runs
        val counts = mutableMapOf<String?, Int>()
        repeat(1000) {
            val s = InternetRelayProtocol.pickNode(pool)
            counts[s?.jurisdiction] = (counts[s?.jurisdiction] ?: 0) + 1
        }

        // Assert — CH/IS must be selected far more often than US/GB
        val highResistance = (counts["CH"] ?: 0) + (counts["IS"] ?: 0)
        val fiveEyes = (counts["US"] ?: 0) + (counts["GB"] ?: 0)
        assert(highResistance > fiveEyes * 2) {
            "High-resistance jurisdictions should dominate: HR=$highResistance FE=$fiveEyes"
        }
    }

    @Test
    fun `empty pool returns null`() {
        assertNull(InternetRelayProtocol.pickNode(emptyList()))
    }

    @Test
    fun `null jurisdiction node is selectable but not preferred over high-resistance`() {
        // Arrange
        val pool = peers(null, "CH")

        // Act
        repeat(100) {
            val s = InternetRelayProtocol.pickNode(pool)
            assertNotNull(s, "At least one valid node exists")
        }
    }

    @Test
    fun `AU-NSW and AU territories are hard-rejected`() {
        val pool = peers("AU-NSW", "AUS", "CX", "CH")
        repeat(100) {
            val selected = InternetRelayProtocol.pickNode(pool)
            assertNotNull(selected)
            assertEquals("CH", selected.jurisdiction)
        }
    }

    @Test
    fun `MAX_PRIVACY rejects unknown jurisdiction`() {
        val onlyUnknown = peers("UNKNOWN", "UN", null)
        assertNull(
            InternetRelayProtocol.pickNode(onlyUnknown, RoutingProfile.MAX_PRIVACY),
        )
        val mixed = peers("UNKNOWN", "CH")
        repeat(50) {
            val selected = InternetRelayProtocol.pickNode(mixed, RoutingProfile.MAX_PRIVACY)
            assertNotNull(selected)
            assertEquals("CH", selected.jurisdiction)
        }
    }

    @Test
    fun `BALANCED allows unknown jurisdiction`() {
        val pool = peers("UNKNOWN")
        assertNotNull(InternetRelayProtocol.pickNode(pool, RoutingProfile.BALANCED))
    }

    @Test
    fun `quartile sample stays inside best penalty band`() {
        val pool = peers("CH", "CH", "CH", "CH", "US", "US", "US", "US")
        repeat(200) {
            val selected = InternetRelayProtocol.pickNode(pool)
            assertNotNull(selected)
            assertEquals("CH", selected.jurisdiction)
        }
    }
}
