package com.privacymesh.core.network

/**
 * RFC 1928 SOCKS5 + RFC 1929 username/password.
 *
 * [isolateId] is the SOCKS5 username; password is always [TorIsolate.PASSWORD].
 * Tor IsolateSOCKSAuth maps each unique username onto its own circuit.
 * System Tor must have `IsolateSOCKSAuth` in the SocksPort config (default on
 * modern Tor). Desktop :1080 is this app's inbound SOCKS — never pass it here.
 */
interface TorSocksConnector {
    suspend fun connect(destHost: String, destPort: Int, isolateId: String): Result<TorConnectedSocket>
    suspend fun isAvailable(): Boolean
}

class TorSocksClient(
    private val host: String,
    private val port: Int,
) : TorSocksConnector {
    override suspend fun isAvailable(): Boolean = tcpProbe(host, port, PROBE_TIMEOUT_MS)

    override suspend fun connect(
        destHost: String,
        destPort: Int,
        isolateId: String,
    ): Result<TorConnectedSocket> {
        val sock = openTcp(host, port, CONNECT_TIMEOUT_MS).getOrElse { return Result.failure(it) }
        return try {
            handshake(sock, destHost, destPort, isolateId)
            Result.success(sock)
        } catch (t: Throwable) {
            sock.close()
            Result.failure(t)
        }
    }

    companion object {
        const val PROBE_TIMEOUT_MS = 2_000
        const val CONNECT_TIMEOUT_MS = 5_000
        private const val VER: Byte = 5
        private const val METHOD_USER_PASS: Byte = 2
        private const val AUTH_VER: Byte = 1
        private const val CMD_CONNECT: Byte = 1
        private const val ATYP_IPV4: Byte = 1
        private const val ATYP_DOMAIN: Byte = 3
        private const val ATYP_IPV6: Byte = 4

        internal fun handshake(
            sock: TorConnectedSocket,
            destHost: String,
            destPort: Int,
            isolateId: String,
        ) {
            sock.writeFully(byteArrayOf(VER, 1, METHOD_USER_PASS))
            val greet = sock.readFully(2)
            require(greet[0] == VER && greet[1] == METHOD_USER_PASS) { "SOCKS5 auth method rejected" }
            sock.writeFully(userPass(isolateId, TorIsolate.PASSWORD))
            val auth = sock.readFully(2)
            require(auth[0] == AUTH_VER && auth[1] == 0.toByte()) { "SOCKS5 username/password rejected" }
            sock.writeFully(connectRequest(destHost, destPort))
            val head = sock.readFully(4)
            require(head[0] == VER && head[1] == 0.toByte()) { "SOCKS5 CONNECT failed" }
            when (head[3]) {
                ATYP_IPV4 -> sock.readFully(6)
                ATYP_DOMAIN -> {
                    val len = sock.readFully(1)[0].toInt() and 0xff
                    sock.readFully(len + 2)
                }
                ATYP_IPV6 -> sock.readFully(18)
                else -> error("SOCKS5 unknown ATYP")
            }
        }

        internal fun userPass(username: String, password: String): ByteArray {
            val u = username.encodeToByteArray()
            val p = password.encodeToByteArray()
            require(u.size in 1..255 && p.size in 1..255)
            val out = ByteArray(3 + u.size + p.size)
            out[0] = AUTH_VER
            out[1] = u.size.toByte()
            u.copyInto(out, 2)
            out[2 + u.size] = p.size.toByte()
            p.copyInto(out, 3 + u.size)
            return out
        }

        internal fun connectRequest(host: String, port: Int): ByteArray {
            val ipv4 = parseIpv4(host)
            val body: ByteArray = if (ipv4 != null) {
                byteArrayOf(VER, CMD_CONNECT, 0, ATYP_IPV4, ipv4[0], ipv4[1], ipv4[2], ipv4[3])
            } else {
                val h = host.encodeToByteArray()
                require(h.size in 1..255)
                byteArrayOf(VER, CMD_CONNECT, 0, ATYP_DOMAIN, h.size.toByte()) + h
            }
            return body + byteArrayOf(((port ushr 8) and 0xff).toByte(), (port and 0xff).toByte())
        }

        private fun parseIpv4(host: String): ByteArray? {
            val parts = host.split('.')
            if (parts.size != 4) return null
            val out = ByteArray(4)
            for (i in 0..3) {
                val n = parts[i].toIntOrNull() ?: return null
                if (n !in 0..255) return null
                out[i] = n.toByte()
            }
            return out
        }
    }
}
