package com.privacymesh.core.network

import android.content.Context
import android.content.Intent
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.SecureLog
import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.delay

/**
 * Android Tor reachability. Probes Orbot/system Tor on 9050 then Tor Browser on
 * 9150. Never 1080. If MAX_PRIVACY and nothing is listening, fires Orbot START
 * and re-probes for up to 10s.
 *
 * TODO: embed tor-android (native library is not currently linked). Do not start
 * an in-process Tor daemon from this class until that dependency exists.
 */
class AndroidTorAvailability(
    private val context: Context,
    private val profileProvider: () -> RoutingProfile,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val canConnect: (String, Int, Int) -> Boolean = { host, port, timeoutMs ->
        probeSocket(host, port, timeoutMs)
    },
    private val startOrbot: () -> Unit = {
        runCatching {
            val intent = Intent(ORBOT_START_ACTION)
            intent.setPackage(ORBOT_PACKAGE)
            context.sendBroadcast(intent)
        }
    },
) : TorAvailability {
    @Volatile
    private var cacheAtMs: Long = 0

    @Volatile
    private var cached: TorEndpoint? = null

    @Volatile
    private var haveCache: Boolean = false

    override fun isUp(): Boolean {
        val now = clockMs()
        if (haveCache && now - cacheAtMs < CachedTorAvailability.CACHE_TTL_MS) return cached != null
        return false
    }

    override suspend fun endpoint(): TorEndpoint? {
        val now = clockMs()
        if (haveCache && now - cacheAtMs < CachedTorAvailability.CACHE_TTL_MS) return cached
        var found = probe()
        if (found == null && profileProvider() == RoutingProfile.MAX_PRIVACY) {
            startOrbot()
            val deadline = clockMs() + ORBOT_WAIT_MS
            while (found == null && clockMs() < deadline) {
                delay(ORBOT_POLL_MS)
                found = probe()
            }
        }
        if (found == null) {
            SecureLog.d(TAG) { "Tor not available" }
        }
        cached = found
        cacheAtMs = clockMs()
        haveCache = true
        return found
    }

    private fun probe(): TorEndpoint? {
        for (p in TorSocksPorts.PROBE_ORDER) {
            if (p == TorSocksPorts.APP_INBOUND) continue
            if (canConnect(HOST, p, TorSocksClient.PROBE_TIMEOUT_MS)) {
                return TorEndpoint(HOST, p)
            }
        }
        return null
    }

    companion object {
        private const val TAG = "Tor"
        private const val HOST = "127.0.0.1"
        private const val ORBOT_PACKAGE = "org.torproject.android"
        private const val ORBOT_START_ACTION = "org.torproject.android.intent.action.START"
        private const val ORBOT_WAIT_MS = 10_000L
        private const val ORBOT_POLL_MS = 500L

        fun probeSocket(host: String, port: Int, timeoutMs: Int): Boolean {
            return try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(host, port), timeoutMs)
                    true
                }
            } catch (_: Exception) {
                false
            }
        }
    }
}
