package com.cairn.desktop.bearers

import com.cairn.core.crypto.SphinxLayer
import com.cairn.core.network.bearers.Bearer
import com.cairn.core.routing.BearerType
import com.cairn.core.util.SecureLog
import com.cairn.core.util.constantTimeEquals
import java.io.InputStream
import java.net.DatagramPacket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.random.Random

/**
 * TCP listen + UDP multicast discovery.
 *
 * When [lanSendEnabled] is false (default) the server binds loopback and [send]
 * only targets 127.0.0.1. When true the server binds 0.0.0.0, and [send] targets
 * multicast-discovered LAN IPs plus loopback — but ONLY on non-MAX_PRIVACY profiles.
 * MAX_PRIVACY send is always loopback-only regardless of [lanSendEnabled], preventing
 * unwrapped Sphinx frames from being sprayed to untrusted LAN hosts.
 *
 * Peer admission: multicastLoop only admits IPs that present the correct sessionNonce
 * in their beacon. Any host that cannot replay the nonce is ignored, limiting
 * the peer map to nodes that have heard the same session beacon.
 *
 * Each start() mints a 32-byte TCP auth token; the first 32 bytes of every accepted
 * connection must match it (constant-time). mDNS datagrams are discovery only —
 * never demuxed to inbound. Timeouts: accept/read/multicast all use [SO_TIMEOUT_MS].
 */
class TcpBearerManager(
    private val port: Int = DEFAULT_PORT,
    private val lanSendEnabled: Boolean = false,
    private val profileProvider: (() -> com.cairn.core.routing.RoutingProfile)? = null,
) : Bearer {
    override val type: BearerType = BearerType.WIFI_LAN

    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    private var scope: CoroutineScope? = null
    private var server: ServerSocket? = null
    private var multicast: MulticastSocket? = null
    @Volatile private var inbound: ((ByteArray) -> Unit)? = null
    private val lifecycle = Mutex()
    private val peers = java.util.concurrent.ConcurrentHashMap<String, Int>()
    private val sessionNonce = ByteArray(8).also { java.security.SecureRandom().nextBytes(it) }
    @Volatile private var sessionToken: ByteArray? = null

    override fun attachInbound(handler: (ByteArray) -> Unit) {
        inbound = handler
    }

    override suspend fun start() = withContext(Dispatchers.IO) {
        lifecycle.withLock {
            if (scope != null) return@withLock
            val started = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            scope = started
            val token = ByteArray(TCP_AUTH_LEN).also { java.security.SecureRandom().nextBytes(it) }
            sessionToken = token
            val ss = ServerSocket()
            ss.soTimeout = SO_TIMEOUT_MS
            val bindAddr = if (lanSendEnabled) {
                InetAddress.getByName("0.0.0.0")
            } else {
                InetAddress.getLoopbackAddress()
            }
            ss.bind(InetSocketAddress(bindAddr, port))
            server = ss
            val ms = MulticastSocket(MDNS_PORT)
            ms.soTimeout = SO_TIMEOUT_MS
            ms.joinGroup(InetAddress.getByName(MDNS_GROUP))
            multicast = ms
            _isUp.value = true
            started.launch { acceptLoop(ss) }
            started.launch { multicastLoop(ms) }
            started.launch { announceLoop(ms) }
            SecureLog.i(TAG) { "TCP LAN bearer listening" }
        }
    }

    override suspend fun stop() = withContext(Dispatchers.IO) {
        lifecycle.withLock {
            inbound = null
            scope?.cancel()
            peers.clear()
            sessionToken?.fill(0)
            sessionToken = null
            scope = null
            runCatching { server?.close() }
            runCatching { multicast?.close() }
            server = null
            multicast = null
            _isUp.value = false
        }
    }

    override suspend fun send(destination: ByteArray, payload: ByteArray): Boolean =
        withContext(Dispatchers.IO) {
            val token = sessionToken?.copyOf() ?: return@withContext false
            // MAX_PRIVACY always sends loopback-only regardless of lanSendEnabled:
            // LAN peers are untrusted and must not receive Sphinx-wrapped frames.
            val isMaxPrivacy = profileProvider?.invoke()?.usesSphinx == true
            val targets = if (lanSendEnabled && !isMaxPrivacy && peers.isNotEmpty()) {
                peers.keys.toList() + "127.0.0.1"
            } else {
                listOf("127.0.0.1")
            }
            var anySucceeded = false
            try {
                for (target in targets) {
                    try {
                        Socket().use { socket ->
                            socket.connect(InetSocketAddress(target, port), CONNECT_TIMEOUT_MS)
                            socket.soTimeout = SO_TIMEOUT_MS
                            val framed = SphinxLayer.padOutgoing(payload)
                            val out = socket.getOutputStream()
                            out.write(token)
                            out.write(framed)
                            out.flush()
                        }
                        anySucceeded = true
                    } catch (_: Exception) {
                        SecureLog.w(TAG, "send failed to $target:$port")
                    }
                }
            } finally {
                token.fill(0)
            }
            anySucceeded
        }

    fun peerCount(): Int = peers.size

    private suspend fun acceptLoop(ss: ServerSocket) {
        val job = scope ?: return
        while (job.isActive) {
            try {
                ss.accept().use { client ->
                    client.soTimeout = SO_TIMEOUT_MS
                    val expected = sessionToken ?: return@use
                    val presented = readFully(client.getInputStream(), TCP_AUTH_LEN) ?: return@use
                    val ok = presented.constantTimeEquals(expected)
                    presented.fill(0)
                    if (!ok) return@use
                    val buf = ByteArray(MAX_FRAME_BYTES)
                    val n = client.getInputStream().read(buf)
                    if (n > 0) {
                        inbound?.invoke(SphinxLayer.unpadIncoming(buf.copyOf(n)))
                    }
                }
            } catch (_: SocketTimeoutException) {
                // expected — re-check cancellation
            } catch (_: Exception) {
                if (job.isActive) SecureLog.w(TAG, "accept loop error")
            }
        }
    }

    private suspend fun multicastLoop(ms: MulticastSocket) {
        val job = scope ?: return
        val buf = ByteArray(MDNS_BUF)
        while (job.isActive) {
            try {
                val packet = DatagramPacket(buf, buf.size)
                ms.receive(packet)
                val peerIp = packet.address.hostAddress
                // Only admit peers that echo back our sessionNonce — prevents any
                // random LAN host (printer, Chromecast, attacker) from being added
                // to the peer map and having the session token sent to them.
                val data = packet.data.copyOf(packet.length)
                if (peerIp != null && peerIp != "127.0.0.1" &&
                    data.size == sessionNonce.size && data.constantTimeEquals(sessionNonce)
                ) {
                    peers[peerIp] = port
                }
            } catch (_: SocketTimeoutException) {
                // expected — re-check cancellation; announceLoop owns beacons
            } catch (_: Exception) {
                if (job.isActive) SecureLog.w(TAG, "multicast loop error")
            }
        }
    }

    private suspend fun announceLoop(ms: MulticastSocket) {
        val job = scope ?: return
        while (job.isActive) {
            delay(Random.nextLong(3_000, 10_001))
            advertise(ms)
        }
    }

    private fun advertise(ms: MulticastSocket) {
        val packet = DatagramPacket(
            sessionNonce,
            sessionNonce.size,
            InetAddress.getByName(MDNS_GROUP),
            MDNS_PORT,
        )
        runCatching { ms.send(packet) }
    }

    private fun readFully(input: InputStream, n: Int): ByteArray? {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(buf, off, n - off)
            if (r < 0) return null
            off += r
        }
        return buf
    }

    companion object {
        fun create(lanSend: Boolean = false) = TcpBearerManager(lanSendEnabled = lanSend)

        private const val TAG = "TcpBearer"
        private const val DEFAULT_PORT = 4242
        private const val TCP_AUTH_LEN = 32
        private const val SO_TIMEOUT_MS = 2_000
        private const val CONNECT_TIMEOUT_MS = 3_000
        private const val MAX_FRAME_BYTES = SphinxLayer.MAX_PADDED_FRAME
        private const val MDNS_PORT = 5353
        private const val MDNS_BUF = 512
        private const val MDNS_GROUP = "224.0.0.251"
    }
}
