package com.privacymesh.desktop.bearers

import com.privacymesh.core.network.JvmTorAvailability
import com.privacymesh.core.network.TorAvailability
import com.privacymesh.core.network.TorWanTransport
import com.privacymesh.core.network.bearers.Bearer
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import java.io.BufferedReader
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
 * Tor SOCKS bearer. Health is the SOCKS probe (9050 then 9150), never :1080
 * (this app's inbound SOCKS). Control port 9051 is a secondary check only.
 *
 * Sends use RFC 1929 IsolateSOCKSAuth (username = hex dest mesh id).
 */
class TorBearerManager(
    private val torAvailability: TorAvailability = JvmTorAvailability(),
    private val controlHost: String = DEFAULT_HOST,
    private val controlPort: Int = DEFAULT_CONTROL_PORT,
    private val wan: TorWanTransport = TorWanTransport(torAvailability),
) : Bearer {
    override val type: BearerType = BearerType.TOR_NON_AU

    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    override suspend fun start() {
        val ep = torAvailability.endpoint()
        _isUp.value = ep != null
        if (ep == null) {
            SecureLog.w(TAG, "Tor SOCKS not available")
            return
        }
        withContext(Dispatchers.IO) {
            runCatching { pingControl() }
        }
    }

    override suspend fun stop() {
        _isUp.value = false
    }

    override suspend fun send(destination: ByteArray, payload: ByteArray): Boolean {
        if (!_isUp.value) return false
        return wan.send(destination, payload)
    }

    private fun pingControl() {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(controlHost, controlPort), CONNECT_TIMEOUT_MS)
            socket.soTimeout = SO_TIMEOUT_MS
            val writer = PrintWriter(socket.getOutputStream(), true)
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
            writer.println("AUTHENTICATE")
            reader.readLine()
            writer.println("QUIT")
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
