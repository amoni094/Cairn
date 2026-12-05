package com.privacymesh.core.network

import com.privacymesh.core.network.bearers.Bearer
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.routing.RoutingProfile
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.runTest

class RecordingSocks : TorSocksConnector {
    val usernames = mutableListOf<String>()
    override suspend fun connect(destHost: String, destPort: Int, isolateId: String): Result<TorConnectedSocket> {
        usernames += isolateId
        return Result.failure(IllegalStateException("record-only"))
    }

    override suspend fun isAvailable(): Boolean = true
}

class FakeTorAvailability(
    private val up: Boolean,
    private val ep: TorEndpoint? = TorEndpoint("127.0.0.1", TorSocksPorts.SYSTEM_TOR),
) : TorAvailability {
    override suspend fun endpoint(): TorEndpoint? = if (up) ep else null
    override fun isUp(): Boolean = up
}

class FakeBearer(
    override val type: BearerType,
    up: Boolean,
    val sent: MutableList<ByteArray> = mutableListOf(),
) : Bearer {
    override val isUp: StateFlow<Boolean> = MutableStateFlow(up)
    override suspend fun start() {}
    override suspend fun stop() {}
    override suspend fun send(destination: ByteArray, payload: ByteArray): Boolean {
        sent += payload
        return true
    }
}

class TorRoutingTest {
    @Test
    fun rendezvousUsesRendezvousIsolateUsername() = runTest {
        val socks = RecordingSocks()
        val http = HttpClient(CIO)
        try {
            val client = RendezvousClient(
                serverUrl = "https://rendezvous.example",
                httpClient = http,
                torAvailability = FakeTorAvailability(true),
                profile = RoutingProfile.MAX_PRIVACY,
                torSocks = socks,
            )
            client.register("aa", listOf("10.0.0.1"))
            assertEquals(listOf(TorIsolate.RENDEZVOUS), socks.usernames)
        } finally {
            http.close()
        }
    }

    @Test
    fun twoMeshSendsUseDistinctIsolateUsernames() = runTest {
        val socks = RecordingSocks()
        val wan = TorWanTransport(
            torAvailability = FakeTorAvailability(true),
            socksFactory = { socks },
            destLookup = { "example.org" to 443 },
            directSend = DirectTcpSender { _, _, _ -> error("WAN must not go direct") },
        )
        val a = ByteArray(16) { 0x11 }
        val b = ByteArray(16) { 0x22 }
        wan.send(a, byteArrayOf(1))
        wan.send(b, byteArrayOf(1))
        assertEquals(2, socks.usernames.size)
        assertEquals(TorIsolate.meshUsername(a), socks.usernames[0])
        assertEquals(TorIsolate.meshUsername(b), socks.usernames[1])
        assertNotEquals(socks.usernames[0], socks.usernames[1])
    }

    @Test
    fun probeUsernamePrefixed() {
        val nonce = ByteArray(16) { 0xAB.toByte() }
        val u = TorIsolate.probeUsername(nonce)
        assertTrue(u.startsWith("probe-"))
        assertEquals("probe-" + TorIsolate.toHex(nonce.copyOfRange(0, 8)), u)
    }
}

class TorRfc1918BypassTest {
    @Test
    fun rfc1918DestSkipsSocks() = runTest {
        val socks = RecordingSocks()
        val directs = mutableListOf<String>()
        val wan = TorWanTransport(
            torAvailability = FakeTorAvailability(true),
            socksFactory = { socks },
            destLookup = { "192.168.1.20" to 7788 },
            directSend = DirectTcpSender { host, _, _ -> directs += host; true },
        )
        assertTrue(wan.send(ByteArray(16) { 1 }, byteArrayOf(9)))
        assertTrue(socks.usernames.isEmpty())
        assertEquals(listOf("192.168.1.20"), directs)
    }

    @Test
    fun ulaAndLoopbackAreLan() {
        assertTrue(WanAddress.isLanOrLoopback("10.1.2.3"))
        assertTrue(WanAddress.isLanOrLoopback("172.16.0.1"))
        assertTrue(WanAddress.isLanOrLoopback("192.168.0.1"))
        assertTrue(WanAddress.isLanOrLoopback("127.0.0.1"))
        assertTrue(WanAddress.isLanOrLoopback("169.254.1.1"))
        assertTrue(WanAddress.isLanOrLoopback("::1"))
        assertTrue(WanAddress.isLanOrLoopback("fc00::1"))
        assertFalse(WanAddress.isLanOrLoopback("8.8.8.8"))
        assertFalse(WanAddress.isLanOrLoopback("1.1.1.1"))
    }
}

class TorMaxPrivacyBlockTest {
    @Test
    fun maxPrivacyTorDownDropsWan() = runTest {
        val inet = FakeBearer(BearerType.INTERNET_TCP, up = true)
        val mgr = BearerManager(
            bearers = listOf(inet),
            profileProvider = { RoutingProfile.MAX_PRIVACY },
            torAvailability = FakeTorAvailability(false),
            destHostLookup = { "8.8.8.8" },
        )
        assertFalse(mgr.send(ByteArray(16) { 1 }, byteArrayOf(1, 2, 3)))
        assertTrue(inet.sent.isEmpty())
    }
}

class TorNeverPort1080Test {
    @Test
    fun probeSkipsAppInboundEvenIfOpen() = runTest {
        val only1080 = CachedTorAvailability(
            ports = listOf(TorSocksPorts.APP_INBOUND, TorSocksPorts.SYSTEM_TOR),
            canConnect = { _, port, _ -> port == TorSocksPorts.APP_INBOUND },
        )
        assertNull(only1080.endpoint())
        assertFalse(only1080.probedPorts().contains(TorSocksPorts.APP_INBOUND))
    }

    @Test
    fun firstReachableIs9050Not1080() = runTest {
        val avail = CachedTorAvailability(
            ports = listOf(TorSocksPorts.APP_INBOUND, TorSocksPorts.SYSTEM_TOR, TorSocksPorts.TOR_BROWSER),
            canConnect = { _, _, _ -> true },
        )
        assertEquals(TorSocksPorts.SYSTEM_TOR, avail.endpoint()?.port)
    }
}

class TorBalancedFallbackTest {
    @Test
    fun balancedTorDownAllowsInternetTcp() = runTest {
        val inet = FakeBearer(BearerType.INTERNET_TCP, up = true)
        val mgr = BearerManager(
            bearers = listOf(inet),
            profileProvider = { RoutingProfile.BALANCED },
            torAvailability = FakeTorAvailability(false),
            destHostLookup = { "8.8.8.8" },
        )
        assertTrue(mgr.send(ByteArray(16) { 1 }, byteArrayOf(1)))
        assertEquals(1, inet.sent.size)
    }
}
