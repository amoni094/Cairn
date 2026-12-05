package com.privacymesh.desktop.tun

import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ClosedChannelException
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * SOCKS5 proxy bound to loopback so apps can reach the mesh without a TUN
 * device (and without root).
 *
 * Supports method `NO_AUTH` and command `CONNECT` with IPv4 (`ATYP=0x01`)
 * and domain (`ATYP=0x03`) destinations. After a success reply the accepted
 * [SocketChannel] is handed to [start]'s `onConnect` callback.
 *
 * @property bindAddress listen address (default `127.0.0.1`)
 * @property port listen port (default `1080`)
 */
class Socks5ProxyServer(
    val bindAddress: String = "127.0.0.1",
    val port: Int = 1080,
) {
    private val running = AtomicBoolean(false)
    private val clientCount = AtomicInteger(0)
    private var server: ServerSocketChannel? = null
    private var acceptJob: Job? = null

    /**
     * Bind and accept clients on [scope]. Each client runs in its own child
     * coroutine. [onConnect] is invoked after a successful CONNECT handshake
     * and owns the channel until it returns.
     */
    suspend fun start(
        scope: CoroutineScope,
        onConnect: suspend (host: String, port: Int, clientChannel: SocketChannel) -> Unit,
    ) {
        if (!running.compareAndSet(false, true)) return
        val listener = ServerSocketChannel.open()
        listener.bind(InetSocketAddress(bindAddress, port))
        listener.configureBlocking(false)
        server = listener
        acceptJob = scope.launch(Dispatchers.IO) {
            while (running.get() && isActive) {
                val client = try {
                    listener.accept()
                } catch (_: ClosedChannelException) {
                    break
                } catch (e: Exception) {
                    if (running.get()) println("Socks5ProxyServer: accept failed: ${e.message}")
                    null
                }
                if (client == null) {
                    delay(ACCEPT_POLL_MS)
                    continue
                }
                if (clientCount.get() >= MAX_CLIENTS) {
                    runCatching { client.close() }
                    continue
                }
                clientCount.incrementAndGet()
                launch(Dispatchers.IO) {
                    try {
                        handleClient(client, onConnect)
                    } finally {
                        clientCount.decrementAndGet()
                    }
                }
            }
        }
    }

    /**
     * Stop accepting and close the listen socket. In-flight clients are closed
     * when their handshake or [start] callback returns.
     */
    fun stop() {
        running.set(false)
        acceptJob?.cancel()
        acceptJob = null
        runCatching { server?.close() }
        server = null
    }

    private suspend fun handleClient(
        client: SocketChannel,
        onConnect: suspend (String, Int, SocketChannel) -> Unit,
    ) {
        try {
            client.configureBlocking(true)
            runCatching { client.socket().soTimeout = READ_TIMEOUT_MS }
            negotiateAuth(client) ?: return
            val target = readConnect(client) ?: return
            writeFully(client, successReply())
            onConnect(target.first, target.second, client)
        } catch (e: Exception) {
            println("Socks5ProxyServer: client error: ${e.message}")
        } finally {
            runCatching { client.close() }
        }
    }

    private fun negotiateAuth(client: SocketChannel): Boolean? {
        val header = readFully(client, 2) ?: return null
        val ver = header[0].toInt() and 0xff
        val nmethods = header[1].toInt() and 0xff
        if (ver != VER) {
            println("Socks5ProxyServer: bad version $ver")
            return null
        }
        val methods = if (nmethods == 0) ByteArray(0) else readFully(client, nmethods) ?: return null
        val noAuth = methods.any { (it.toInt() and 0xff) == NO_AUTH }
        if (!noAuth && nmethods > 0) {
            writeFully(client, byteArrayOf(VER.toByte(), NO_ACCEPTABLE.toByte()))
            return null
        }
        writeFully(client, byteArrayOf(VER.toByte(), NO_AUTH.toByte()))
        return true
    }

    private fun readConnect(client: SocketChannel): Pair<String, Int>? {
        val head = readFully(client, 4) ?: return null
        val ver = head[0].toInt() and 0xff
        val cmd = head[1].toInt() and 0xff
        val atyp = head[3].toInt() and 0xff
        if (ver != VER) return fail(client, REP_GENERAL)
        if (cmd != CMD_CONNECT) return fail(client, REP_CMD_NOT_SUPPORTED)
        val host = when (atyp) {
            ATYP_IPV4 -> {
                val addr = readFully(client, 4) ?: return null
                addr.joinToString(".") { (it.toInt() and 0xff).toString() }
            }
            ATYP_DOMAIN -> {
                val lenBuf = readFully(client, 1) ?: return null
                val len = lenBuf[0].toInt() and 0xff
                val name = readFully(client, len) ?: return null
                name.decodeToString()
            }
            else -> return fail(client, REP_ATYP_NOT_SUPPORTED)
        }
        val portBytes = readFully(client, 2) ?: return null
        val port = ((portBytes[0].toInt() and 0xff) shl 8) or (portBytes[1].toInt() and 0xff)
        return host to port
    }

    private fun fail(client: SocketChannel, rep: Int): Nothing? {
        runCatching {
            writeFully(
                client,
                byteArrayOf(
                    VER.toByte(),
                    rep.toByte(),
                    RSV.toByte(),
                    ATYP_IPV4.toByte(),
                    0, 0, 0, 0,
                    0, 0,
                ),
            )
        }
        return null
    }

    private fun successReply(): ByteArray {
        val bind = InetSocketAddress(bindAddress, port)
        val ip = bind.address.address.let { if (it.size == 4) it else byteArrayOf(127, 0, 0, 1) }
        val p = bind.port
        return byteArrayOf(
            VER.toByte(),
            REP_SUCCESS.toByte(),
            RSV.toByte(),
            ATYP_IPV4.toByte(),
            ip[0], ip[1], ip[2], ip[3],
            ((p shr 8) and 0xff).toByte(),
            (p and 0xff).toByte(),
        )
    }

    private fun readFully(channel: SocketChannel, n: Int): ByteArray? {
        val buf = ByteBuffer.allocate(n)
        while (buf.hasRemaining()) {
            val r = channel.read(buf)
            if (r < 0) return null
        }
        return buf.array()
    }

    private fun writeFully(channel: SocketChannel, bytes: ByteArray) {
        val buf = ByteBuffer.wrap(bytes)
        while (buf.hasRemaining()) {
            channel.write(buf)
        }
    }

    companion object {
        /** SOCKS protocol version. */
        const val VER = 0x05
        /** No authentication required. */
        const val NO_AUTH = 0x00
        /** No acceptable methods. */
        const val NO_ACCEPTABLE = 0xff
        /** CONNECT command. */
        const val CMD_CONNECT = 0x01
        /** Reserved byte, must be zero. */
        const val RSV = 0x00
        /** IPv4 address type. */
        const val ATYP_IPV4 = 0x01
        /** Domain name address type. */
        const val ATYP_DOMAIN = 0x03
        /** Succeeded. */
        const val REP_SUCCESS = 0x00
        /** General SOCKS server failure. */
        const val REP_GENERAL = 0x01
        /** Command not supported. */
        const val REP_CMD_NOT_SUPPORTED = 0x07
        /** Address type not supported. */
        const val REP_ATYP_NOT_SUPPORTED = 0x08
        const val MAX_CLIENTS = 64
        private const val READ_TIMEOUT_MS = 30_000
        private const val ACCEPT_POLL_MS = 20L
    }
}
