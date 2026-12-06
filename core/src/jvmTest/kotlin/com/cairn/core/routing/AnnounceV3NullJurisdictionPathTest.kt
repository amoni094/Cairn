package com.cairn.core.routing

import com.cairn.core.network.MeshPreferences
import com.cairn.core.network.MixCapablePeer
import com.cairn.core.network.MixCapableTracker
import com.cairn.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runTest

class AnnounceV3NullJurisdictionPathTest {
    @Test
    fun maxPrivacyAcceptsRfV3PeerWithNoJurisdiction() = runTest {
        val selector = PathSelector(
            CompellabilityScorer(),
            BearerDiversityScorer(),
            FakeMeshPreferences(AdvancedRoutingConfig.DEFAULT),
        )
        val hops = (0 until 20).map { i ->
            PathSelector.CandidateHop(
                peer = MixCapablePeer(
                    meshId = ByteArray(16) { i.toByte() },
                    mixPublicKey = ByteArray(32) { (i + 1).toByte() },
                    isMixCapable = true,
                    isInternetCapable = false,
                    jurisdiction = null,
                    interfaceIsRf = true,
                    isRfBearer = true,
                    lastSeenMs = System.currentTimeMillis(),
                    inboundBearer = BearerType.BLE,
                    signatureValid = true,
                    seenCount = MixCapableTracker.MIN_SIGHTINGS,
                    firstSeenMs = System.currentTimeMillis() - MixCapableTracker.MIN_UPTIME_MS,
                ),
                inboundBearer = BearerType.BLE,
                estimatedRttMs = 20,
                loopFailRate = 0.0,
                geographicRegion = "US",
                rfNeighbourhood = "n$i",
                inviteLineage = "l$i",
            )
        }
        val result = selector.select(RoutingProfile.MAX_PRIVACY, hops)
        assertTrue(result is AppResult.Success, "expected path, got $result")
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
