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
class BleBearerManager @Inject constructor() : Bearer by StubUpBearer(
    type = BearerType.BLE,
    tag = "BleBearer",
    startLog = "start stub — no BLE scan issued",
)

/**
 * RF stubs that only flip [Bearer.isUp]. Real radio code replaces this
 * delegation; keep start/stop side-effect free besides the log + flag.
 */
internal class StubUpBearer(
    override val type: BearerType,
    private val tag: String,
    private val startLog: String,
    private val upOnStart: Boolean = true,
) : Bearer {
    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    override suspend fun start() {
        SecureLog.d(tag) { startLog }
        _isUp.value = upOnStart
    }

    override suspend fun stop() {
        _isUp.value = false
    }
}
