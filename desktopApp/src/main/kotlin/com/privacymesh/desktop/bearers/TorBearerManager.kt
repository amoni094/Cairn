package com.privacymesh.desktop.bearers

import com.privacymesh.core.network.bearers.Bearer
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import java.io.BufferedReader
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStreamReader
import java.io.PrintWriter
import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/**
 * Tor control-port bearer. Connects to 127.0.0.1:[controlPort] (default 9051).
 * AUTHENTICATE is attempted; failure leaves the bearer down (fail closed).
 */
class TorBearerManager(
    private val controlHost: String = DEFAULT_HOST,
    private val controlPort: Int = DEFAULT_CONTROL_PORT,
) : Bearer {
    override val type: BearerType = BearerType.TOR_NON_AU

    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    override suspend fun start() = withContext(Dispatchers.IO) {
        try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(controlHost, controlPort), CONNECT_TIMEOUT_MS)
                socket.soTimeout = SO_TIMEOUT_MS
                val writer = PrintWriter(socket.getOutputStream(), true)
                val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
                writer.println("AUTHENTICATE")
                val line = reader.readLine()
                _isUp.value = line != null && line.startsWith("250")
                writer.println("QUIT")
            }
        } catch (_: Exception) {
            _isUp.value = false
            SecureLog.w(TAG, "Tor control port not available")
        }
    }

    override suspend fun stop() {
        _isUp.value = false
    }

    override suspend fun send(destination: ByteArray, payload: ByteArray): Boolean {
        if (!_isUp.value) return false
        val hostname = destination.joinToString("") { b -> String.format("%02x", b.toInt() and 0xFF) } + ".mesh"
        return socks5Send(hostname, 7788, payload)
    }

    private fun socks5Send(host: String, port: Int, payload: ByteArray): Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress("127.0.0.1", 9050), 3_000)
                socket.soTimeout = 5000
                val out = DataOutputStream(socket.getOutputStream())
                val input = DataInputStream(socket.getInputStream())
                out.write(byteArrayOf(5, 1, 0))
                out.flush()
                val greeting = ByteArray(2)
                input.readFully(greeting)
                if (greeting[0] != 5.toByte() || greeting[1] != 0.toByte()) return false
                val hostBytes = host.toByteArray(Charsets.US_ASCII)
                out.writeByte(5)
                out.writeByte(1)
                out.writeByte(0)
                out.writeByte(3)
                out.writeByte(hostBytes.size)
                out.write(hostBytes)
                out.writeByte((port shr 8) and 0xFF)
                out.writeByte(port and 0xFF)
                out.flush()
                val response = ByteArray(10)
                input.readFully(response)
                if (response[1] != 0.toByte()) return false
                out.write(payload)
                out.flush()
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        private const val TAG = "TorBearer"
        private const val DEFAULT_HOST = "127.0.0.1"
        private const val DEFAULT_CONTROL_PORT = 9051
        private const val CONNECT_TIMEOUT_MS = 3_000
        private const val SO_TIMEOUT_MS = 2_000
    }
}
