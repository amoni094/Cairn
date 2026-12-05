package com.privacymesh.core.network.bearers

import com.privacymesh.core.network.TorAvailability
import com.privacymesh.core.network.TorWanTransport
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Tor-as-bearer. Uses a system/Orbot SOCKS port when reachable.
 * tor-android is not a Gradle dependency in this tree — do not start an
 * embedded daemon here (see AndroidTorAvailability).
 *
 * UNIX control socket + CookieAuthentication remain available for a future
 * embedded build. Never interpolate untrusted bridge lines into torrc or paths.
 */
@Singleton
class TorBearerManager @Inject constructor(
    private val torAvailability: TorAvailability,
) : Bearer {
    override val type: BearerType = BearerType.TOR_NON_AU
    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    @Volatile
    var enabledByUser: Boolean = false

    private val wan = TorWanTransport(torAvailability)

    override suspend fun start() {
        val ep = torAvailability.endpoint()
        _isUp.value = ep != null
        if (ep == null) {
            SecureLog.d(TAG) { "Tor SOCKS not reachable" }
        }
    }

    override suspend fun stop() {
        _isUp.value = false
    }

    override suspend fun send(destination: ByteArray, payload: ByteArray): Boolean {
        if (!_isUp.value) return false
        return wan.send(destination, payload)
    }

    private companion object {
        const val TAG = "TorBearer"
    }
}
