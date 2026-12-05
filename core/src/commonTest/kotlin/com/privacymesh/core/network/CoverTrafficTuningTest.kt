package com.privacymesh.core.network

import com.privacymesh.core.crypto.NaclBridge
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.routing.RoutingProfileState
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

@OptIn(ExperimentalCoroutinesApi::class)
class CoverTrafficTuningTest {

    @Test
    fun `tier coverIntervalMs defaults`() {
        assertEquals(0L, RoutingProfile.SOS.coverIntervalMs)
        assertEquals(10_000L, RoutingProfile.INTERNET_DOWN_RELAY.coverIntervalMs)
        assertEquals(5_000L, RoutingProfile.BALANCED.coverIntervalMs)
        assertEquals(2_000L, RoutingProfile.MAX_PRIVACY.coverIntervalMs)
        assertEquals(10_000L, RoutingProfile.BALANCED.effectiveCoverIntervalMs(batterySaverMode = true))
        assertEquals(
            10_000L,
            RoutingProfileState(RoutingProfile.BALANCED, batterySaverMode = true).effectiveCoverIntervalMs,
        )
        assertEquals(0L, RoutingProfile.SOS.effectiveCoverIntervalMs(batterySaverMode = true))
        assertTrue(RoutingProfile.SOS.usesCoverTraffic.not())
        assertEquals(2_000L, RoutingProfile.MIX_EMIT_INTERVAL_MS)
        assertEquals(2_000L, RoutingProfile.BALANCED.mixEmitIntervalMs)
        assertEquals(
            2_000L,
            RoutingProfileState(RoutingProfile.BALANCED, isMixRelay = true).emitIntervalMs(),
        )
        assertEquals(
            5_000L,
            RoutingProfileState(RoutingProfile.BALANCED, isMixRelay = false).emitIntervalMs(),
        )
        assertEquals(
            0L,
            RoutingProfileState(RoutingProfile.SOS, isMixRelay = true).emitIntervalMs(),
        )
    }

    @Test
    fun `SOS profile emitter sends 0 packets`() = runTest {
        val tracker = MixCapableTracker()
        seedMix(tracker)
        val emitter = CoverTrafficEmitter(tracker, SphinxLayer(), ReticulumBridge())
        emitter.updateProfile(RoutingProfile.SOS)
        val job = launch { emitter.runForever() }
        try {
            advanceTimeBy(30_000)
            runCurrent()
            assertNull(emitter.lastEmitted)
            assertNull(emitter.emitOnce())
        } finally {
            job.cancel()
        }
    }

    @Test
    fun `MAX_PRIVACY emitter sends at least one packet within 6s`() = runTest {
        val tracker = MixCapableTracker()
        seedMix(tracker)
        val emitter = CoverTrafficEmitter(tracker, SphinxLayer(), ReticulumBridge())
        emitter.updateProfile(RoutingProfile.MAX_PRIVACY)
        val mean = RoutingProfile.MAX_PRIVACY.coverIntervalMs
        assertEquals(2_000L, mean)
        emitter.delaySampler = { mean }
        val job = launch { emitter.runForever() }
        try {
            advanceTimeBy(6_000)
            runCurrent()
            assertNotNull(emitter.lastEmitted, "MAX_PRIVACY cover should fire within 6s at 2s mean")
        } finally {
            job.cancel()
        }
    }

    @Test
    fun `batterySaverMode doubles BALANCED interval — no packet within 4s`() = runTest {
        val tracker = MixCapableTracker()
        seedMix(tracker)
        val emitter = CoverTrafficEmitter(tracker, SphinxLayer(), ReticulumBridge())
        emitter.updateProfile(RoutingProfile.BALANCED, batterySaverMode = true)
        assertEquals(10_000L, emitter.currentState().effectiveCoverIntervalMs)
        emitter.delaySampler = { emitter.currentState().effectiveCoverIntervalMs }
        val job = launch { emitter.runForever() }
        try {
            advanceTimeBy(4_000)
            runCurrent()
            assertNull(emitter.lastEmitted, "battery-saver BALANCED mean is 10s; nothing within 4s")
        } finally {
            job.cancel()
        }
    }

    @Test
    fun `mix relay BALANCED emits at MAX_PRIVACY 2s mean`() = runTest {
        val tracker = MixCapableTracker()
        seedMix(tracker)
        val emitter = CoverTrafficEmitter(tracker, SphinxLayer(), ReticulumBridge())
        emitter.updateProfile(RoutingProfileState(RoutingProfile.BALANCED, isMixRelay = true))
        assertEquals(2_000L, emitter.currentState().emitIntervalMs())
        emitter.delaySampler = { emitter.currentState().emitIntervalMs() }
        val job = launch { emitter.runForever() }
        try {
            advanceTimeBy(6_000)
            runCurrent()
            assertNotNull(emitter.lastEmitted, "mix-relay cover should fire at 2s mean even on BALANCED")
        } finally {
            job.cancel()
        }
    }

    private suspend fun seedMix(tracker: MixCapableTracker, count: Int = 3) {
        val nacl = NaclBridge()
        val first = System.currentTimeMillis() - MixCapableTracker.MIN_UPTIME_MS - 1_000
        val now = System.currentTimeMillis()
        repeat(count) { i ->
            val priv = ByteArray(32) { (9 + i).toByte() }
            nacl.clampX25519(priv)
            val pub = nacl.x25519Base(priv)
            val mesh = ByteArray(16) { (7 + i).toByte() }
            val peer = MixCapablePeer(
                meshId = mesh,
                mixPublicKey = pub,
                isMixCapable = true,
                isInternetCapable = false,
                interfaceIsRf = true,
                isRfBearer = true,
                signatureValid = true,
                lastSeenMs = first,
                inboundBearer = BearerType.WIFI_LAN,
            )
            tracker.upsert(peer)
            tracker.upsert(peer.copy(lastSeenMs = now, meshId = mesh.copyOf(), mixPublicKey = pub.copyOf()))
        }
    }
}
