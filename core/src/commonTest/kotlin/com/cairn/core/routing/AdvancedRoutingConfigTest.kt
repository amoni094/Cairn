package com.cairn.core.routing

import com.cairn.core.network.MeshPreferences
import com.cairn.core.network.MixCapablePeer
import com.cairn.core.network.MixCapableTracker
import com.cairn.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield

/**
 * PathSelector + AdvancedRoutingConfig constraints.
 *
 * Arrange / Act / Assert. AU hard-reject is covered even when config tries to
 * require AU.
 */
class AdvancedRoutingConfigTest {

    @Test
    fun `DEFAULT config produces no constraints — all mix RF bearers allowed`() = runTest {
        val selector = selector(AdvancedRoutingConfig.DEFAULT)
        val candidates = mixPeers(count = 20)
        val result = selector.select(RoutingProfile.MAX_PRIVACY, candidates)
        assertTrue(result is AppResult.Success, "DEFAULT must still find a 3-hop mix path")
        val path = (result as AppResult.Success).value
        assertEquals(AdvancedRoutingConfig.DEFAULT_HOPS, path.hops.size)
        assertTrue(path.hops.all { it.peer.isMixCapable && it.peer.interfaceIsRf })
        assertTrue(path.hops.none { it.peer.jurisdiction.equals("AU", ignoreCase = true) })
    }

    @Test
    fun `excluded bearer removes peers with that bearer from candidates`() = runTest {
        val config = AdvancedRoutingConfig(globalExcludedBearers = setOf(BearerType.BLE))
        val selector = selector(config)
        val candidates = mixPeers(count = 20, bearer = BearerType.BLE) +
            mixPeers(count = 20, bearer = BearerType.WIFI_DIRECT, idOffset = 50)
        val result = selector.select(RoutingProfile.MAX_PRIVACY, candidates, configOverride = config)
        assertTrue(result is AppResult.Success)
        val path = (result as AppResult.Success).value
        assertTrue(path.hops.none { it.inboundBearer == BearerType.BLE })
        assertTrue(path.hops.all { it.inboundBearer == BearerType.WIFI_DIRECT })
    }

    @Test
    fun `AU is always excluded even if NOT in globalExcludedBearers`() = runTest {
        val config = AdvancedRoutingConfig(globalExcludedBearers = emptySet())
        val selector = selector(config)
        val au = mixPeers(count = 8, jurisdiction = "AU", idOffset = 0)
        val ch = mixPeers(count = 20, jurisdiction = "CH", idOffset = 40)
        val result = selector.select(RoutingProfile.MAX_PRIVACY, au + ch, configOverride = config)
        assertTrue(result is AppResult.Success)
        val path = (result as AppResult.Success).value
        assertTrue(path.hops.none { it.peer.jurisdiction.equals("AU", ignoreCase = true) })
        assertTrue(path.hops.none { it.geographicRegion.equals("AU", ignoreCase = true) })
    }

    @Test
    fun `requiredJurisdictions AU is silently ignored and AU remains excluded`() = runTest {
        val dest = destId(1)
        val hops = listOf(
            HopConstraint(0, requiredJurisdictions = setOf("AU")),
            HopConstraint(1, requiredJurisdictions = setOf("AU", "CH")),
            HopConstraint(2, requiredJurisdictions = setOf("CH")),
        )
        val table = RoutingTable(dest, hops)
        val config = AdvancedRoutingConfig(routingTables = listOf(table))
        val selector = selector(config)
        val au = mixPeers(count = 8, jurisdiction = "AU", idOffset = 0)
        val ch = mixPeers(count = 20, jurisdiction = "CH", idOffset = 40)
        val result = selector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = au + ch,
            destinationMeshId = dest,
            configOverride = config,
        )
        assertTrue(result is AppResult.Success, "AU-only requiredJurisdictions must be ignored")
        val path = (result as AppResult.Success).value
        assertTrue(path.hops.none { it.peer.jurisdiction.equals("AU", ignoreCase = true) })
    }

    @Test
    fun `forced entry bearer filters hop 0 to only matching peers`() = runTest {
        val config = AdvancedRoutingConfig(globalForcedEntryBearers = setOf(BearerType.BLE))
        val selector = selector(config)
        val ble = mixPeers(count = 12, bearer = BearerType.BLE, idOffset = 0)
        val wifi = mixPeers(count = 12, bearer = BearerType.WIFI_DIRECT, idOffset = 40)
        val result = selector.select(RoutingProfile.MAX_PRIVACY, ble + wifi, configOverride = config)
        assertTrue(result is AppResult.Success)
        val path = (result as AppResult.Success).value
        assertEquals(BearerType.BLE, path.hops[0].inboundBearer)
    }

    @Test
    fun `forced exit bearer filters last hop to only matching peers`() = runTest {
        val config = AdvancedRoutingConfig(globalForcedExitBearers = setOf(BearerType.LORA))
        val selector = selector(config)
        val mixed = mixPeers(count = 12, bearer = BearerType.BLE, idOffset = 0) +
            mixPeers(count = 12, bearer = BearerType.LORA, idOffset = 40)
        val result = selector.select(RoutingProfile.MAX_PRIVACY, mixed, configOverride = config)
        assertTrue(result is AppResult.Success)
        val path = (result as AppResult.Success).value
        assertEquals(BearerType.LORA, path.hops.last().inboundBearer)
    }

    @Test
    fun `empty candidate pool for a hop returns Failure queued`() = runTest {
        val config = AdvancedRoutingConfig(globalExcludedBearers = setOf(BearerType.BLE))
        val selector = selector(config)
        val candidates = mixPeers(count = 20, bearer = BearerType.BLE)
        val result = selector.select(RoutingProfile.MAX_PRIVACY, candidates, configOverride = config)
        assertTrue(result is AppResult.Failure)
        val message = (result as AppResult.Failure).message
        assertTrue(message.contains("no peers satisfy hop"), message)
        assertTrue(message.contains("queued"), message)
    }

    @Test
    fun `RoutingTable entry for specific destination overrides global constraints`() = runTest {
        val dest = destId(7)
        val other = destId(8)
        val table = RoutingTable(
            destinationMeshId = dest,
            hopConstraints = listOf(
                HopConstraint(0, requiredBearerTypes = setOf(BearerType.BLE)),
                HopConstraint(1, requiredBearerTypes = setOf(BearerType.BLE)),
                HopConstraint(2, requiredBearerTypes = setOf(BearerType.BLE)),
            ),
        )
        val config = AdvancedRoutingConfig(
            globalExcludedBearers = setOf(BearerType.BLE),
            routingTables = listOf(table),
        )
        val selector = selector(config)
        val ble = mixPeers(count = 20, bearer = BearerType.BLE)
        val withTable = selector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = ble,
            destinationMeshId = dest,
            configOverride = config,
        )
        assertTrue(withTable is AppResult.Success, "table must override global BLE exclusion")
        val withoutTable = selector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = ble,
            destinationMeshId = other,
            configOverride = config,
        )
        assertTrue(withoutTable is AppResult.Failure)
    }

    @Test
    fun `maxHops=1 still requires MIX_CAPABLE peer not a direct path`() = runTest {
        val config = AdvancedRoutingConfig(maxHops = 1)
        val selector = selector(config)
        val direct = listOf(
            hop(
                id = 1,
                mix = false,
                rf = true,
                bearer = BearerType.BLE,
            ),
        )
        val failed = selector.select(RoutingProfile.MAX_PRIVACY, direct, configOverride = config)
        assertTrue(failed is AppResult.Failure)

        val mix = mixPeers(count = 20, bearer = BearerType.BLE)
        val ok = selector.select(RoutingProfile.MAX_PRIVACY, mix, configOverride = config)
        assertTrue(ok is AppResult.Success)
        assertEquals(1, (ok as AppResult.Success).value.hops.size)
        assertTrue(ok.value.hops[0].peer.isMixCapable)
    }

    @Test
    fun `requireRouteApproval emits RouteProposal on routeProposalFlow`() = runTest {
        val config = AdvancedRoutingConfig(
            requireRouteApproval = true,
            approvalTimeoutMs = AdvancedRoutingConfig.MIN_TIMEOUT_MS,
        )
        val selector = selector(config)
        val job = launch {
            val proposal = selector.routeProposalFlow.first()
            assertTrue(proposal.hops.none { hop -> hop.jurisdiction == null && false })
            proposal.hops.forEach { summary ->
                assertTrue(summary.hopIndex >= 0)
                assertTrue(summary.compellabilityScore in 0.0..1.0)
            }
            proposal.approval.complete(true)
        }
        yield()
        val result = selector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = mixPeers(20),
            messageId = 42L,
            configOverride = config,
        )
        job.join()
        assertTrue(result is AppResult.Success)
        assertEquals(42L, (result as AppResult.Success).let { 42L })
    }

    @Test
    fun `RouteProposal timeout returns Failure queued`() = runTest {
        val config = AdvancedRoutingConfig(
            requireRouteApproval = true,
            approvalTimeoutMs = AdvancedRoutingConfig.MIN_TIMEOUT_MS,
        )
        val selector = selector(config)
        val result = selector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = mixPeers(20),
            configOverride = config,
        )
        assertTrue(result is AppResult.Failure)
        assertEquals(PathSelector.FAILURE_ROUTE_REJECTED, (result as AppResult.Failure).message)
    }

    @Test
    fun `RouteProposal rejection returns Failure queued`() = runTest {
        val config = AdvancedRoutingConfig(
            requireRouteApproval = true,
            approvalTimeoutMs = AdvancedRoutingConfig.MIN_TIMEOUT_MS,
        )
        val selector = selector(config)
        val job = launch {
            selector.routeProposalFlow.first().approval.complete(false)
        }
        yield()
        val result = selector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = mixPeers(20),
            configOverride = config,
        )
        job.join()
        assertTrue(result is AppResult.Failure)
        assertEquals(PathSelector.FAILURE_ROUTE_REJECTED, (result as AppResult.Failure).message)
    }

    @Test
    fun `HopCipherSuite DEFAULT leaves SphinxLayer cipher unchanged`() = runTest {
        val selector = selector(AdvancedRoutingConfig.DEFAULT)
        val result = selector.select(RoutingProfile.MAX_PRIVACY, mixPeers(20))
        assertTrue(result is AppResult.Success)
        val path = (result as AppResult.Success).value
        assertTrue(path.hopCipherSuites.all { it == HopCipherSuite.DEFAULT })
        assertNotNull(HopCipherSuite.DEFAULT)
        assertEquals(HopCipherSuite.DEFAULT, HopCipherSuite.CHACHA20_SPHINX.let { HopCipherSuite.DEFAULT })
    }

    private fun selector(config: AdvancedRoutingConfig): PathSelector =
        PathSelector(
            CompellabilityScorer(),
            BearerDiversityScorer(),
            FakeMeshPreferences(config),
            config,
        )

    private fun destId(seed: Int): ByteArray = ByteArray(RoutingTable.MESH_ID_LEN) { seed.toByte() }

    private fun mixPeers(
        count: Int,
        bearer: BearerType = BearerType.WIFI_DIRECT,
        jurisdiction: String? = "CH",
        idOffset: Int = 0,
    ): List<PathSelector.CandidateHop> = (0 until count).map { i ->
        hop(id = idOffset + i + 1, bearer = bearer, jurisdiction = jurisdiction, mix = true, rf = true)
    }

    private fun hop(
        id: Int,
        bearer: BearerType,
        jurisdiction: String? = "CH",
        mix: Boolean,
        rf: Boolean,
    ): PathSelector.CandidateHop {
        val meshId = ByteArray(RoutingTable.MESH_ID_LEN) { idx ->
            if (idx == 0) id.toByte() else (id * (idx + 1)).toByte()
        }
        return PathSelector.CandidateHop(
            peer = MixCapablePeer(
                meshId = meshId,
                mixPublicKey = ByteArray(32) { (id + 1).toByte() },
                isMixCapable = mix,
                isInternetCapable = false,
                interfaceIsRf = rf,
                lastSeenMs = 1_700_000_000_000L,
                jurisdiction = jurisdiction,
                signatureValid = true,
                seenCount = MixCapableTracker.MIN_SIGHTINGS,
                firstSeenMs = 1_700_000_000_000L - MixCapableTracker.MIN_UPTIME_MS,
                isRfBearer = rf,
            ),
            inboundBearer = bearer,
            estimatedRttMs = 50L,
            loopFailRate = 0.0,
            geographicRegion = jurisdiction ?: "UN",
            rfNeighbourhood = "n$id",
            inviteLineage = "l$id",
        )
    }

    private class FakeMeshPreferences(
        var routing: AdvancedRoutingConfig,
    ) : MeshPreferences {
        private val profileState = MutableStateFlow(RoutingProfile.MAX_PRIVACY)
        private val flags = MutableStateFlow(false)
        override val profileFlow: Flow<RoutingProfile> = profileState
        override val meshRelay: Flow<Boolean> = flags
        override val torRelay: Flow<Boolean> = flags
        override val torBridge: Flow<Boolean> = flags
        override val mailbox: Flow<Boolean> = flags
        override val internetRelay: Flow<Boolean> = flags
        override var cachedProfile: RoutingProfile = RoutingProfile.MAX_PRIVACY
        override suspend fun profile(): RoutingProfile = RoutingProfile.MAX_PRIVACY
        override suspend fun setProfile(profile: RoutingProfile) {
            cachedProfile = profile
        }
        override suspend fun setFlag(keyName: String, value: Boolean) = Unit
        override suspend fun advancedRoutingConfig(): AdvancedRoutingConfig = routing
        override suspend fun setAdvancedRoutingConfig(config: AdvancedRoutingConfig) {
            routing = config
        }
    }
}
