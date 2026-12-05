package com.privacymesh.tunnel

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Called after a successful SOCKS5 CONNECT parse.
 *
 * [clientChannel] is the accepted client [ByteChannel] (typed as [Any] so
 * platform code can also pass a `SocketChannel`). Return true if the relay
 * was accepted.
 */
fun interface Socks5ConnectHandler {
    suspend fun onConnect(session: TunnelSession, clientChannel: Any): Boolean
}

/**
 * Pure-Kotlin coroutine SOCKS5 server (CONNECT only, RFC 1928).
 *
 * Methods: 0x00 no-auth. Address types: IPv4 (0x01) and domain (0x03).
 * Byte-level socket IO lives in [TcpServer] actuals.
 */
class Socks5Server(
    val host: String = DEFAULT_HOST,
    val port: Int = DEFAULT_PORT,
    val scope: CoroutineScope,
) {
    private val mutex = Mutex()
    private var server: TcpServer? = null
    private var acceptJob: Job? = null
    private val sessions = TunnelSessionTable()

    /**
     * Bind and accept connections, running SOCKS5 negotiation on [scope].
     */
    suspend fun start(handler: Socks5ConnectHandler) {
        mutex.withLock {
            if (server != null) return
            val tcp = TcpServer(host, port)
            tcp.bind()
            server = tcp
            acceptJob = scope.launch {
                tcp.acceptLoop(scope) { client ->
                    handleClient(client, handler)
                }
            }
        }
    }

    /** Stop accepting and close the listen socket. */
    fun stop() {
        acceptJob?.cancel()
        acceptJob = null
        server?.close()
        server = null
    }

    private suspend fun handleClient(client: ByteChannel, handler: Socks5ConnectHandler) {
        try {
            if (!negotiateNoAuth(client)) return
            val request = readConnectRequest(client) ?: run {
                writeReply(client, REP_GENERAL_FAILURE)
                return
            }
            val dstIp = when (request.atyp) {
                ATYP_IPV4 -> request.dstAddr
                ATYP_DOMAIN -> {
                    val name = request.dstAddr.decodeToString()
                    resolveHostIpv4(name)
                }
                else -> null
            }
            if (dstIp == null || dstIp.size != IPV4_ADDR_BYTES) {
                writeReply(client, REP_ADDRESS_NOT_SUPPORTED)
                return
            }
            val pkt = TunPacket(
                raw = ByteArray(0),
                protocol = IpProtocol.TCP,
                srcIp = LOCALHOST_IPV4.copyOf(),
                dstIp = dstIp,
                srcPort = 0,
                dstPort = request.dstPort,
            )
            val session = sessions.getOrCreate(pkt)
            writeReply(client, REP_SUCCEEDED, bindAddr = dstIp, bindPort = request.dstPort)
            val accepted = handler.onConnect(session, client)
            if (!accepted) {
                sessions.remove(session.id)
            }
        } finally {
            client.close()
        }
    }

    private suspend fun negotiateNoAuth(client: ByteChannel): Boolean {
        val head = client.readExact(NMETHODS_HEADER_SIZE) ?: return false
        if (head[0] != VER) return false
        val nMethods = head[1].toInt() and BYTE_MASK
        if (nMethods < 1) return false
        val methods = client.readExact(nMethods) ?: return false
        val ok = methods.any { it == METHOD_NO_AUTH }
        if (!ok) {
            client.writeFully(byteArrayOf(VER, METHOD_NO_ACCEPTABLE))
            return false
        }
        client.writeFully(byteArrayOf(VER, METHOD_NO_AUTH))
        return true
    }

    private suspend fun readConnectRequest(client: ByteChannel): ConnectRequest? {
        val head = client.readExact(REQUEST_FIXED_SIZE) ?: return null
        if (head[0] != VER) return null
        val cmd = head[1]
        val atyp = head[3]
        if (cmd != CMD_CONNECT) {
            // Drain remaining address bytes best-effort then reply.
            writeReply(client, REP_COMMAND_NOT_SUPPORTED)
            return null
        }
        val addr: ByteArray = when (atyp) {
            ATYP_IPV4 -> client.readExact(IPV4_ADDR_BYTES) ?: return null
            ATYP_DOMAIN -> {
                val lenBuf = client.readExact(1) ?: return null
                val len = lenBuf[0].toInt() and BYTE_MASK
                if (len < 1) return null
                client.readExact(len) ?: return null
            }
            ATYP_IPV6 -> {
                client.readExact(IPV6_ADDR_BYTES)
                writeReply(client, REP_ADDRESS_NOT_SUPPORTED)
                return null
            }
            else -> {
                writeReply(client, REP_ADDRESS_NOT_SUPPORTED)
                return null
            }
        }
        val portBuf = client.readExact(PORT_BYTES) ?: return null
        val dstPort = ((portBuf[0].toInt() and BYTE_MASK) shl 8) or (portBuf[1].toInt() and BYTE_MASK)
        return ConnectRequest(atyp = atyp, dstAddr = addr, dstPort = dstPort)
    }

    private suspend fun writeReply(
        client: ByteChannel,
        rep: Byte,
        bindAddr: ByteArray = UNBOUND_IPV4,
        bindPort: Int = 0,
    ) {
        val out = ByteArray(REPLY_IPV4_SIZE)
        out[0] = VER
        out[1] = rep
        out[2] = RSV
        out[3] = ATYP_IPV4
        val addr = if (bindAddr.size == IPV4_ADDR_BYTES) bindAddr else UNBOUND_IPV4
        addr.copyInto(out, 4)
        out[8] = (bindPort ushr 8).toByte()
        out[9] = bindPort.toByte()
        client.writeFully(out)
    }

    private class ConnectRequest(
        val atyp: Byte,
        val dstAddr: ByteArray,
        val dstPort: Int,
    )

    companion object {
        const val DEFAULT_HOST: String = "127.0.0.1"
        const val DEFAULT_PORT: Int = 1080

        private const val VER: Byte = 0x05
        private const val METHOD_NO_AUTH: Byte = 0x00
        private val METHOD_NO_ACCEPTABLE: Byte = 0xFF.toByte()
        private const val CMD_CONNECT: Byte = 0x01
        private const val ATYP_IPV4: Byte = 0x01
        private const val ATYP_DOMAIN: Byte = 0x03
        private const val ATYP_IPV6: Byte = 0x04
        private const val RSV: Byte = 0x00
        private const val REP_SUCCEEDED: Byte = 0x00
        private const val REP_GENERAL_FAILURE: Byte = 0x01
        private const val REP_COMMAND_NOT_SUPPORTED: Byte = 0x07
        private const val REP_ADDRESS_NOT_SUPPORTED: Byte = 0x08
        private const val BYTE_MASK: Int = 0xFF
        private const val NMETHODS_HEADER_SIZE: Int = 2
        private const val REQUEST_FIXED_SIZE: Int = 4
        private const val IPV4_ADDR_BYTES: Int = 4
        private const val IPV6_ADDR_BYTES: Int = 16
        private const val PORT_BYTES: Int = 2
        private const val REPLY_IPV4_SIZE: Int = 10
        private val LOCALHOST_IPV4: ByteArray = byteArrayOf(127, 0, 0, 1)
        private val UNBOUND_IPV4: ByteArray = byteArrayOf(0, 0, 0, 0)
    }
}

private suspend fun ByteChannel.readExact(count: Int): ByteArray? {
    val buf = ByteArray(count)
    var filled = 0
    while (filled < count) {
        val n = read(buf, filled, count - filled)
        if (n <= 0) return null
        filled += n
    }
    return buf
}
