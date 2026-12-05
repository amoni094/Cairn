package com.privacymesh.core.network.bearers

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import android.os.PowerManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.BleCoverIdentity
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.random.Random
import kotlinx.coroutines.delay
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

    /**
     * Daily rotating GATT characteristic UUID for a future send path.
     * Service UUID is the standard Battery Service (0x180F) so advertisements
     * are deniable. Service UUID rotates daily to prevent passive enumeration.
     * Peers negotiate using the LXMF announce handshake after connecting.
     */
    @Volatile
    private var dailyCharUuid: String = BleCoverIdentity.dailyCharacteristicUuid()

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            deliverScanBytes(result.scanRecord?.bytes)
        }

        override fun onBatchScanResults(results: MutableList<ScanResult>) {
            results.forEach { deliverScanBytes(it.scanRecord?.bytes) }
        }

        override fun onScanFailed(errorCode: Int) {
            SecureLog.w(TAG, "scan failed")
            scanning = false
            _isUp.value = false
        }
    }

    private fun deliverScanBytes(raw: ByteArray?) {
        if (raw == null) return
        onPacket?.invoke(SphinxLayer.unpadIncoming(raw))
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
        delay(Random.nextLong(0L, 5_001L))
        if (scanning) return
        val scanner = adapter.bluetoothLeScanner
        if (scanner == null) {
            SecureLog.w(TAG, "BluetoothLeScanner unavailable")
            _isUp.value = false
            return
        }
        val settings = ScanSettings.Builder()
            .setScanMode(scanMode())
            .setLegacy(false)
            .setReportDelay(REPORT_DELAY_MS)
            .build()
        dailyCharUuid = BleCoverIdentity.dailyCharacteristicUuid()
        val filters = listOf(
            ScanFilter.Builder()
                .setServiceUuid(ParcelUuid.fromString(dailyCharUuid))
                .build(),
            ScanFilter.Builder()
                .setServiceUuid(ParcelUuid.fromString(BleCoverIdentity.COVER_SERVICE_UUID))
                .build(),
        )
        val started = runCatching {
            scanner.startScan(filters, settings, scanCallback)
            true
        }.getOrElse { err ->
            SecureLog.w(TAG, "batched startScan failed; retrying without batch")
            val immediate = ScanSettings.Builder()
                .setScanMode(scanMode())
                .setLegacy(false)
                .setReportDelay(0)
                .build()
            runCatching {
                scanner.startScan(filters, immediate, scanCallback)
                true
            }.onFailure { retryErr ->
                SecureLog.e(TAG, "startScan failed", retryErr)
            }.getOrDefault(false)
        }
        if (started) {
            scanning = true
            _isUp.value = true
            SecureLog.d(TAG) { "long-lived BLE scan started cover=${BleCoverIdentity.COVER_SERVICE_SHORT} daily=$dailyCharUuid" }
        } else {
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

    private fun scanMode(): Int {
        val pm = context.getSystemService(PowerManager::class.java)
        val constrained = pm?.isPowerSaveMode == true || pm?.isInteractive == false
        return if (constrained) ScanSettings.SCAN_MODE_BALANCED else ScanSettings.SCAN_MODE_LOW_LATENCY
    }

    private companion object {
        const val TAG = "BleBearer"
        const val REPORT_DELAY_MS = 2_000L
    }
}
