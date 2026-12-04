package com.privacymesh.core.network.bearers

import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Tor-as-bearer. Opt-in. tor-android is not a Gradle dependency in this tree.
 *
 * TODO: UNIX control socket in app-private dir, CookieAuthentication, never
 * interpolate untrusted bridge lines into torrc.
 */
@Singleton
class TorBearerManager @Inject constructor() : Bearer {
    override val type: BearerType = BearerType.TOR_NON_AU
    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    @Volatile
    var enabledByUser: Boolean = false

    override suspend fun start() {
        if (!enabledByUser) {
            SecureLog.d("TorBearer") { "opt-in is off; not starting Tor" }
            _isUp.value = false
            return
        }
        SecureLog.w("TorBearer", "tor-android not linked; interface only")
        _isUp.value = false
    }

    override suspend fun stop() {
        _isUp.value = false
    }
}
