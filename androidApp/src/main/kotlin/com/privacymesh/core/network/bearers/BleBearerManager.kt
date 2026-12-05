package com.privacymesh.core.network.bearers

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * BLE GATT/ads bearer. One long-lived passive scan with
 * ScanSettings.setLegacy(false); never startScan per discovery attempt
 * (API 24 5/30s cap).
 */
@Singleton
class BleBearerManager @Inject constructor(
    @ApplicationContext private val context: Context,
) : Bearer {
    override val type: BearerType = BearerType.BLE
    /** BLE is receive-only until GATT client + fragmentation is implemented. */
    override val canSend: Boolean = false

    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    @Volatile
    var onPacket: ((ByteArray) -> Unit)? = null

    @Volatile
    private var scanning: Boolean = false

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val raw = result.scanRecord?.bytes ?: return
            onPacket?.invoke(raw)
        }

        override fun onScanFailed(errorCode: Int) {
            SecureLog.w(TAG, "scan failed")
            scanning = false
            _isUp.value = false
        }
    }

    @SuppressLint("MissingPermission")
    override suspend fun start() {
        if (scanning) return
        val adapter = context.getSystemService(BluetoothManager::class.java)?.adapter
        val bleSupported = context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)
        if (adapter == null || !bleSupported || !adapter.isEnabled) {
            SecureLog.w(TAG, "Bluetooth adapter or BLE unavailable")
            _isUp.value = false
            return
        }
        if (!hasScanPermission()) {
            SecureLog.w(TAG, "BLE scan permission not granted")
            _isUp.value = false
            return
        }
        val scanner = adapter.bluetoothLeScanner
        if (scanner == null) {
            SecureLog.w(TAG, "BluetoothLeScanner unavailable")
            _isUp.value = false
            return
        }
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .setLegacy(false)
            .setReportDelay(0)
            .build()
        runCatching {
            scanner.startScan(emptyList(), settings, scanCallback)
            scanning = true
            _isUp.value = true
            SecureLog.d(TAG) { "long-lived BLE scan started" }
        }.onFailure { err ->
            SecureLog.e(TAG, "startScan failed", err)
            scanning = false
            _isUp.value = false
        }
    }

    @SuppressLint("MissingPermission")
    override suspend fun stop() {
        onPacket = null
        val scanner = context.getSystemService(BluetoothManager::class.java)
            ?.adapter
            ?.bluetoothLeScanner
        if (scanner != null && hasScanPermission()) {
            runCatching { scanner.stopScan(scanCallback) }
        }
        scanning = false
        _isUp.value = false
    }

    override suspend fun send(destination: ByteArray, payload: ByteArray): Boolean = false

    private fun hasScanPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            context.checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            context.checkSelfPermission(Manifest.permission.BLUETOOTH) ==
                PackageManager.PERMISSION_GRANTED
        }
    }

    private companion object {
        const val TAG = "BleBearer"
    }
}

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
