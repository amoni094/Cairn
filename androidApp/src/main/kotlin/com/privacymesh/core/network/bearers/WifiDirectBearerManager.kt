package com.privacymesh.core.network.bearers

import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Wi-Fi Direct bearer.
 *
 * TODO: WifiP2pManager initialize + requestPeers. ACCESS_FINE_LOCATION is
 * declared only for this scan path.
 */
@Singleton
class WifiDirectBearerManager @Inject constructor() : Bearer {
    override val type: BearerType = BearerType.WIFI_DIRECT
    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    override suspend fun start() {
        SecureLog.d("WifiDirect") { "start stub — no P2P discovery issued" }
        _isUp.value = true
    }

    override suspend fun stop() {
        _isUp.value = false
    }
}
