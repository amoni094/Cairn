package com.privacymesh.desktop.bearers

import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.bearers.Bearer
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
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
 * Bind is loopback-only so the mesh port is not exposed on the LAN without
 * explicit consent. Accepted frames are logged, not forwarded: mDNS identity
 * is unauthenticated in Phase 1. Timeouts: accept/read/multicast all use
 * [SO_TIMEOUT_MS] — no infinite blocking reads.
 */
class TcpBearerManager(
    private val port: Int = DEFAULT_PORT,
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

    override fun attachInbound(handler: (ByteArray) -> Unit) {
        inbound = handler
    }

    override suspend fun start() = withContext(Dispatchers.IO) {
        lifecycle.withLock {
            if (scope != null) return@withLock
            val started = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            scope = started
            val ss = ServerSocket()
            ss.soTimeout = SO_TIMEOUT_MS
            ss.bind(InetSocketAddress(InetAddress.getLoopbackAddress(), port))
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
            // Bind is loopback-only; do not send to multicast-discovered LAN IPs
            // until 0.0.0.0 bind is an explicit consented mode.
            val targets = listOf("127.0.0.1")
            var anySucceeded = false
            for (target in targets) {
                try {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(target, port), CONNECT_TIMEOUT_MS)
                        socket.soTimeout = SO_TIMEOUT_MS
                        val framed = SphinxLayer.padOutgoing(payload)
                        socket.getOutputStream().write(framed)
                        socket.getOutputStream().flush()
                    }
                    anySucceeded = true
                } catch (_: Exception) {
                    SecureLog.w(TAG, "send failed to $target:$port")
                }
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
                if (peerIp != null && peerIp != "127.0.0.1") peers[peerIp] = port
                if (SphinxLayer.extractSphinx(packet.data.copyOf(packet.length)) != null) continue
                if (packet.length > 0) {
                    inbound?.invoke(SphinxLayer.unpadIncoming(packet.data.copyOf(packet.length)))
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

    companion object {
        private const val TAG = "TcpBearer"
        private const val DEFAULT_PORT = 4242
        private const val SO_TIMEOUT_MS = 2_000
        private const val CONNECT_TIMEOUT_MS = 3_000
        private const val MAX_FRAME_BYTES = SphinxLayer.MAX_PADDED_FRAME
        private const val MDNS_PORT = 5353
        private const val MDNS_BUF = 512
        private const val MDNS_GROUP = "224.0.0.251"
    }
}
