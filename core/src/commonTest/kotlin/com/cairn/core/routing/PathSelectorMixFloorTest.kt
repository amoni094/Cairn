package com.cairn.core.routing

import com.cairn.core.network.MeshPreferences
import com.cairn.core.network.MixCapablePeer
import com.cairn.core.network.MixCapableTracker
import com.cairn.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runTest

class PathSelectorMixFloorTest {

    @Test
    fun `minMixSetSize defaults`() {
        assertEquals(3, RoutingProfile.BALANCED.minMixSetSize)
        assertEquals(5, RoutingProfile.INTERNET_DOWN_RELAY.minMixSetSize)
        assertEquals(20, RoutingProfile.MAX_PRIVACY.minMixSetSize)
        assertEquals(2_000L, RoutingProfile.MIX_EMIT_INTERVAL_MS)
        assertEquals(2_000L, RoutingProfile.MAX_PRIVACY.mixEmitIntervalMs)
        assertEquals(2_000L, RoutingProfile.BALANCED.mixEmitIntervalMs)
    }

    @Test
    fun `2 mixes plus MAX_PRIVACY returns null`() = runTest {
        val selector = selector()
        val result = selector.select(RoutingProfile.MAX_PRIVACY, mixPeers(2))
        assertTrue(result is AppResult.Failure)
        assertNull((result as? AppResult.Success)?.value)
        val message = (result as AppResult.Failure).message
        assertTrue(message.contains("Mix set too small"), message)
        assertTrue(message.contains("2 < 20"), message)
    }

    @Test
    fun `20 mixes plus MAX_PRIVACY returns a path`() = runTest {
        val selector = selector()
        val result = selector.select(RoutingProfile.MAX_PRIVACY, mixPeers(20))
        assertTrue(result is AppResult.Success, "20 honest mixes must clear the MAX_PRIVACY floor")
        val path = (result as AppResult.Success).value
        assertEquals(3, path.hops.size)
        assertEquals(3, path.hops.map { it.peer.meshId.contentToString() }.toSet().size)
    }

    private fun selector(): PathSelector {
        val config = AdvancedRoutingConfig.DEFAULT
        return PathSelector(
            CompellabilityScorer(),
            BearerDiversityScorer(),
            FakeMeshPreferences(config),
            config,
        )
    }

    private fun mixPeers(count: Int): List<PathSelector.CandidateHop> = (0 until count).map { i ->
        val id = i + 1
        val meshId = ByteArray(RoutingTable.MESH_ID_LEN) { idx ->
            if (idx == 0) id.toByte() else (id * (idx + 1)).toByte()
        }
        PathSelector.CandidateHop(
            peer = MixCapablePeer(
                meshId = meshId,
                mixPublicKey = ByteArray(32) { (id + 1).toByte() },
                isMixCapable = true,
                isInternetCapable = false,
                interfaceIsRf = true,
                lastSeenMs = 1_700_000_000_000L,
                jurisdiction = "CH",
                signatureValid = true,
                seenCount = MixCapableTracker.MIN_SIGHTINGS,
                firstSeenMs = 1_700_000_000_000L - MixCapableTracker.MIN_UPTIME_MS,
                isRfBearer = true,
            ),
            inboundBearer = BearerType.WIFI_DIRECT,
            estimatedRttMs = 50L,
            loopFailRate = 0.0,
            geographicRegion = "CH",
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
