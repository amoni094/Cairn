package com.privacymesh.core.network

import com.privacymesh.core.routing.BearerType
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class MixCapableTrackerTest {

    @Test
    fun `mixSet rejects unsigned internet-only and brand-new peers`() = runTest {
        val tracker = MixCapableTracker()
        val now = System.currentTimeMillis()
        tracker.upsert(
            peer(
                id = 1,
                signatureValid = false,
                firstSeenMs = now - MixCapableTracker.MIN_UPTIME_MS - 1,
                seenCount = 5,
            ),
        )
        tracker.upsert(
            peer(
                id = 2,
                signatureValid = true,
                interfaceIsRf = false,
                isRfBearer = false,
                inbound = BearerType.INTERNET_TCP,
                firstSeenMs = now - MixCapableTracker.MIN_UPTIME_MS - 1,
                seenCount = 5,
            ),
        )
        tracker.upsert(
            peer(
                id = 3,
                signatureValid = true,
                firstSeenMs = now,
                seenCount = 1,
            ),
        )
        assertTrue(tracker.mixSet().isEmpty())
    }

    @Test
    fun `mixSet accepts signed RF peer after two sightings and 10 min`() = runTest {
        val tracker = MixCapableTracker()
        val first = System.currentTimeMillis() - MixCapableTracker.MIN_UPTIME_MS - 1_000
        val mesh = ByteArray(16) { 7 }
        tracker.upsert(
            MixCapablePeer(
                meshId = mesh,
                mixPublicKey = ByteArray(32) { 1 },
                isMixCapable = true,
                isInternetCapable = false,
                interfaceIsRf = true,
                isRfBearer = true,
                signatureValid = true,
                lastSeenMs = first,
                inboundBearer = BearerType.WIFI_LAN,
            ),
        )
        tracker.upsert(
            MixCapablePeer(
                meshId = mesh.copyOf(),
                mixPublicKey = ByteArray(32) { 1 },
                isMixCapable = true,
                isInternetCapable = false,
                interfaceIsRf = true,
                isRfBearer = true,
                signatureValid = true,
                lastSeenMs = System.currentTimeMillis(),
                inboundBearer = BearerType.WIFI_LAN,
            ),
        )
        assertEquals(1, tracker.mixSet().size)
        assertTrue(tracker.mixSet().single().signatureValid)
        assertTrue(tracker.mixSet().single().seenCount >= MixCapableTracker.MIN_SIGHTINGS)
    }

    @Test
    fun `mixEligible predicate is independent of tracker storage`() {
        val now = 1_000_000L
        val ok = MixCapablePeer(
            meshId = ByteArray(16) { 1 },
            mixPublicKey = ByteArray(32) { 2 },
            isMixCapable = true,
            isInternetCapable = false,
            interfaceIsRf = true,
            isRfBearer = true,
            signatureValid = true,
            firstSeenMs = now - MixCapableTracker.MIN_UPTIME_MS,
            seenCount = 2,
            lastSeenMs = now,
        )
        assertTrue(MixCapableTracker.mixEligible(ok, now))
        assertFalse(MixCapableTracker.mixEligible(ok.copy(signatureValid = false), now))
        assertFalse(MixCapableTracker.mixEligible(ok.copy(interfaceIsRf = false, isRfBearer = false), now))
        assertFalse(MixCapableTracker.mixEligible(ok.copy(seenCount = 1), now))
        assertFalse(MixCapableTracker.mixEligible(ok.copy(firstSeenMs = now), now))
    }

    private fun peer(
        id: Int,
        signatureValid: Boolean,
        interfaceIsRf: Boolean = true,
        isRfBearer: Boolean = true,
        inbound: BearerType = BearerType.WIFI_LAN,
        firstSeenMs: Long,
        seenCount: Int,
    ) = MixCapablePeer(
        meshId = ByteArray(16) { id.toByte() },
        mixPublicKey = ByteArray(32) { 1 },
        isMixCapable = true,
        isInternetCapable = false,
        interfaceIsRf = interfaceIsRf,
        isRfBearer = isRfBearer,
        signatureValid = signatureValid,
        firstSeenMs = firstSeenMs,
        seenCount = seenCount,
        lastSeenMs = System.currentTimeMillis(),
        inboundBearer = inbound,
    )
}
