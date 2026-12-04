package com.privacymesh.core.network.bearers

import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Wi-Fi LAN / mDNS-style local discovery.
 *
 * TODO: NsdManager registration once Reticulum UDP interface is wired.
 */
@Singleton
class WifiLanBearerManager @Inject constructor() : Bearer {
    override val type: BearerType = BearerType.WIFI_LAN
    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    override suspend fun start() {
        SecureLog.d("WifiLan") { "start stub — no NSD discovery issued" }
        _isUp.value = true
    }

    override suspend fun stop() {
        _isUp.value = false
    }
}
