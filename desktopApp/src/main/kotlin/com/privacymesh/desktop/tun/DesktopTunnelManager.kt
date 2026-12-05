package com.privacymesh.desktop.tun

import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import com.privacymesh.desktop.daemon.DesktopDaemon
import com.privacymesh.tunnel.TunnelConfig
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * TUN + SOCKS5 + mesh daemon orchestration for the JVM desktop app.
 *
 * TUN requires root and captures system-wide traffic. SOCKS5 on
 * `127.0.0.1:[DesktopTunnelConfig.socks5Port]` is the no-root path.
 *
 * @property config interface and proxy settings
 * @property daemon mesh background loop
 * @property scope structured-concurrency parent for read/accept loops
 */
class DesktopTunnelManager(
    val config: DesktopTunnelConfig,
    val daemon: DesktopDaemon,
    val scope: CoroutineScope,
    private val preferences: MeshPreferences? = null,
) {
    private val lifecycle = Mutex()
    private val started = AtomicBoolean(false)
    private val platform = PlatformTun.forCurrentOs()
    private var handle: TunHandle? = null
    private var readLoop: TunReadLoop? = null
    private var readJob: Job? = null
    private var socks: Socks5ProxyServer? = null

    /**
     * Invoked for every IPv4/IPv6 frame read from the TUN device.
     * Assign this to forward host traffic into the mesh.
     */
    var onTunPacket: (suspend (ByteArray) -> Unit)? = null

    /**
     * Invoked when the mesh has an inbound IP packet destined for the host.
     * Bound in [start] to write the frame onto the TUN fd.
     */
    var onMeshPacket: (suspend (ByteArray) -> Unit)? = null

    /**
     * Bring up TUN (best-effort), start the read loop, optionally bind SOCKS5,
     * then start [daemon].
     *
     * SOCKS5-only success is treated as success so unprivileged users can
     * still route selected apps. Failure is returned only when nothing started.
     */
    suspend fun start(): AppResult<Unit> = lifecycle.withLock {
        if (started.get()) return@withLock AppResult.Success(Unit)
        val mtu = if (preferences?.cachedProfile == RoutingProfile.MAX_PRIVACY) {
            TunnelConfig.MAX_PRIVACY_MTU
        } else {
            config.mtu
        }
        val tun = platform.open(config.tunName, config.tunAddress, config.prefixLen, mtu)
        handle = tun
        val tunOk = tun.fd >= 0
        if (tunOk) {
            platform.setMtu(tun, mtu)
            onMeshPacket = { packet -> writeTun(packet) }
            val loop = TunReadLoop(tun, mtu)
            readLoop = loop
            readJob = scope.launch {
                loop.start(this) { packet ->
                    onTunPacket?.invoke(packet)
                }
            }
        } else {
            println("DesktopTunnelManager: TUN unavailable (${tun.name}); continuing without system-wide capture")
        }

        var socksOk = false
        if (config.socks5Enabled) {
            val proxy = Socks5ProxyServer(port = config.socks5Port)
            socks = proxy
            runCatching {
                proxy.start(scope) { host, port, channel ->
                    println("DesktopTunnelManager: SOCKS5 CONNECT $host:$port")
                    // Hold the client until it disconnects; mesh TCP mapping is later.
                    withContext(Dispatchers.IO) {
                        val buf = java.nio.ByteBuffer.allocate(8192)
                        while (channel.isOpen) {
                            buf.clear()
                            if (channel.read(buf) < 0) break
                        }
                    }
                }
                socksOk = true
            }.onFailure {
                println("DesktopTunnelManager: SOCKS5 bind failed: ${it.message}")
                socks = null
            }
        }

        daemon.start()
        if (!tunOk && !socksOk) {
            return@withLock AppResult.Failure("neither TUN nor SOCKS5 could start")
        }
        started.set(true)
        AppResult.Success(Unit)
    }

    /**
     * Stop SOCKS5, the TUN read loop, close the TUN fd, and stop [daemon].
     */
    suspend fun stop() = lifecycle.withLock {
        socks?.stop()
        socks = null
        readLoop?.stop()
        readLoop = null
        readJob?.cancel()
        readJob = null
        handle?.let { platform.close(it) }
        handle = null
        onMeshPacket = null
        runCatching { daemon.stop() }
        started.set(false)
    }

    /**
     * Write an inbound IPv4 datagram onto the TUN fd (no-op if TUN is down).
     */
    suspend fun writeMeshPacket(packet: ByteArray) {
        onMeshPacket?.invoke(packet)
    }

    private fun writeTun(packet: ByteArray) {
        val h = handle ?: return
        if (h.fd < 0 || packet.isEmpty()) return
        try {
            val os = System.getProperty("os.name").orEmpty().lowercase()
            if (os.contains("win")) {
                WindowsTun.writePacket(h, packet)
            } else {
                PosixLibC.INSTANCE.write(h.fd, packet, packet.size)
            }
        } catch (t: Throwable) {
            println("DesktopTunnelManager: TUN write failed: ${t.message}")
        }
    }
}

/**
 * Desktop tunnel endpoints.
 *
 * @property tunName requested interface name
 * @property tunAddress IPv4 address assigned to the TUN (Linux best-effort)
 * @property prefixLen CIDR prefix for [tunAddress]
 * @property mtu TUN MTU and read-buffer size
 * @property socks5Port loopback SOCKS5 port
 * @property socks5Enabled bind the no-root SOCKS5 listener
 */
data class DesktopTunnelConfig(
    val tunName: String = "pmesh0",
    val tunAddress: String = "10.13.37.1",
    val prefixLen: Int = 24,
    val mtu: Int = 1500,
    val socks5Port: Int = 1080,
    val socks5Enabled: Boolean = true,
)
