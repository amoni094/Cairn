package com.privacymesh.core.network.bearers

import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * BLE GATT/ads bearer.
 *
 * TODO: one long-lived passive ScanSettings.setLegacy(false) scan with
 * neverForLocation. Do not startScan per discovery attempt (API 24 5/30s cap).
 */
@Singleton
class BleBearerManager @Inject constructor() : Bearer {
    override val type: BearerType = BearerType.BLE
    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    override suspend fun start() {
        SecureLog.d("BleBearer") { "start stub — no BLE scan issued" }
        _isUp.value = true
    }

    override suspend fun stop() {
        _isUp.value = false
    }
}
