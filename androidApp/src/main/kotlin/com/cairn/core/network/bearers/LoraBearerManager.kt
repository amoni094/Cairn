package com.cairn.core.network.bearers

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.cairn.core.routing.BearerType
import com.cairn.core.util.SecureLog
import com.hoho.android.usbserial.driver.UsbSerialDriver
import com.hoho.android.usbserial.driver.UsbSerialPort
import com.hoho.android.usbserial.driver.UsbSerialProber
import dagger.hilt.android.qualifiers.ApplicationContext
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * USB-serial LoRa bearer for RYLR998/RAK811 AT modules.
 * Missing hardware or permission must not crash the process.
 */
@Singleton
class LoraBearerManager @Inject constructor(
    @ApplicationContext private val context: Context,
) : Bearer {
    override val type: BearerType = BearerType.LORA

    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    @Volatile
    private var inbound: ((ByteArray) -> Unit)? = null

    @Volatile
    private var localMeshId: ByteArray? = null

    @Volatile
    private var localAddress: Int = 0

    private val portLock = Any()
    private var usbManager: UsbManager? = null
    private var serialPort: UsbSerialPort? = null
    private var connection: UsbDeviceConnection? = null
    private var receiverRegistered = false
    private val started = AtomicBoolean(false)

    private var scope: CoroutineScope? = null
    private val atMutex = Mutex()

    @Volatile
    private var pendingReply: CompletableDeferred<Boolean>? = null

    private val permissionReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            if (intent.action != USB_PERMISSION_ACTION) return
            val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
            val device = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(UsbManager.EXTRA_DEVICE)
            }
            if (!granted || device == null) {
                SecureLog.w(TAG, "USB serial permission denied")
                _isUp.value = false
                return
            }
            scope?.launch { openGrantedDevice(device) }
        }
    }

    fun configure(localMeshId: ByteArray) {
        val copy = localMeshId.copyOf()
        this.localMeshId = copy
        localAddress = meshIdToAddress(copy)
        SecureLog.d(TAG) { "local LoRa address configured" }
    }

    override fun attachInbound(handler: (ByteArray) -> Unit) {
        inbound = handler
    }

    override suspend fun start() {
        if (!started.compareAndSet(false, true)) return
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val manager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
        if (manager == null) {
            SecureLog.w(TAG, "UsbManager unavailable")
            _isUp.value = false
            return
        }
        usbManager = manager
        registerPermissionReceiver()
        val drivers = runCatching {
            UsbSerialProber.getDefaultProber().findAllDrivers(manager)
        }.getOrElse { err ->
            SecureLog.e(TAG, "USB serial probe failed", err)
            emptyList()
        }
        if (drivers.isEmpty()) {
            SecureLog.w(TAG, "no USB serial device")
            _isUp.value = false
            return
        }
        val driver = drivers[0]
        if (!manager.hasPermission(driver.device)) {
            requestUsbPermission(manager, driver.device)
            return
        }
        openDriver(manager, driver)
    }

    override suspend fun stop() {
        started.set(false)
        unregisterPermissionReceiver()
        scope?.cancel()
        scope = null
        pendingReply?.cancel()
        pendingReply = null
        inbound = null
        closePort()
        _isUp.value = false
    }

    override suspend fun send(destination: ByteArray, payload: ByteArray): Boolean {
        if (!_isUp.value) return false
        val destAddr = meshIdToAddress(destination)
        val fragments = LoraFragmenter.fragment(destination, payload)
        for (fragment in fragments) {
            val hex = fragment.toHex()
            val cmd = "AT+SEND=$destAddr,${hex.length},$hex"
            if (!sendAt(cmd)) return false
        }
        return true
    }

    private suspend fun openGrantedDevice(device: UsbDevice) {
        val manager = usbManager ?: return
        val drivers = runCatching {
            UsbSerialProber.getDefaultProber().findAllDrivers(manager)
        }.getOrDefault(emptyList())
        val driver = drivers.firstOrNull { it.device.deviceId == device.deviceId } ?: return
        openDriver(manager, driver)
    }

    private suspend fun openDriver(manager: UsbManager, driver: UsbSerialDriver) {
        val ok = runCatching {
            val conn = manager.openDevice(driver.device)
            if (conn == null) {
                SecureLog.w(TAG, "openDevice returned null")
                false
            } else {
                val port = driver.ports[0]
                try {
                    port.open(conn)
                    port.setParameters(
                        BAUD,
                        8,
                        UsbSerialPort.STOPBITS_1,
                        UsbSerialPort.PARITY_NONE,
                    )
                    synchronized(portLock) {
                        connection = conn
                        serialPort = port
                    }
                    true
                } catch (e: Exception) {
                    // Ensure resources are released if setup fails after open
                    runCatching { port.close() }
                    runCatching { conn.close() }
                    throw e
                }
            }
        }.getOrElse { err ->
            SecureLog.e(TAG, "USB serial open failed", err)
            false
        }
        if (!ok) {
            _isUp.value = false
            closePort()
            return
        }
        val reader = scope?.launch { readLoop() }
        if (!runConfigureSequence()) {
            SecureLog.w(TAG, "LoRa AT configure failed")
            reader?.cancel()
            closePort()
            _isUp.value = false
            return
        }
        _isUp.value = true
        SecureLog.d(TAG) { "LoRa serial bearer up" }
    }

    private suspend fun runConfigureSequence(): Boolean {
        val addr = localMeshId?.let { meshIdToAddress(it) } ?: localAddress
        val commands = listOf(
            "AT+ADDRESS=$addr",
            "AT+NETWORKID=18",
            "AT+BAND=915000000",
            "AT+CRFOP=22",
            "AT+PARAMETER=9,7,1,12",
        )
        for (cmd in commands) {
            if (!sendAt(cmd)) return false
        }
        return true
    }

    private suspend fun sendAt(command: String): Boolean = atMutex.withLock {
        withContext(Dispatchers.IO) {
            val deferred = CompletableDeferred<Boolean>()
            pendingReply = deferred
            val bytes = "$command\r\n".toByteArray(StandardCharsets.US_ASCII)
            val written = synchronized(portLock) {
                val port = serialPort
                if (port == null) {
                    -1
                } else {
                    runCatching { port.write(bytes, WRITE_TIMEOUT_MS) }.getOrDefault(-1)
                }
            }
            if (written <= 0) {
                pendingReply = null
                return@withContext false
            }
            val ok = withTimeoutOrNull(AT_REPLY_TIMEOUT_MS) { deferred.await() } == true
            if (pendingReply === deferred) pendingReply = null
            ok
        }
    }

    private suspend fun readLoop() {
        val buf = ByteArray(READ_BUF)
        val lineBuf = StringBuilder()
        while (isActive) {
            val n = synchronized(portLock) {
                val port = serialPort ?: return
                runCatching { port.read(buf, READ_TIMEOUT_MS) }.getOrDefault(0)
            }
            if (n <= 0) continue
            val chunk = String(buf, 0, n, StandardCharsets.US_ASCII)
            for (ch in chunk) {
                if (ch == '\n') {
                    val line = lineBuf.toString().trim('\r', '\n', ' ')
                    lineBuf.setLength(0)
                    if (line.isNotEmpty()) handleLine(line)
                } else {
                    lineBuf.append(ch)
                }
            }
        }
    }

    private fun handleLine(line: String) {
        when {
            line.startsWith("+RCV=") -> handleReceive(line)
            // RYLR998 firmware replies "+OK"; accept both "+OK" and bare "OK"
            line.contains("OK") && !line.startsWith("+ERR") -> pendingReply?.complete(true)
            line.startsWith("+ERR") -> pendingReply?.complete(false)
        }
    }

    private fun handleReceive(line: String) {
        val body = line.removePrefix("+RCV=")
        val parts = body.split(',')
        if (parts.size < 3) return
        val hex = parts[2]
        val raw = hex.decodeHex() ?: return
        val assembled = LoraFragmenter.ingest(raw) ?: return
        val payload = assembled.second
        inbound?.invoke(payload)
    }

    private fun requestUsbPermission(manager: UsbManager, device: UsbDevice) {
        val intent = Intent(USB_PERMISSION_ACTION).setPackage(context.packageName)
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pending = PendingIntent.getBroadcast(context, 0, intent, flags)
        manager.requestPermission(device, pending)
        SecureLog.d(TAG) { "requested USB serial permission" }
    }

    private fun registerPermissionReceiver() {
        if (receiverRegistered) return
        val filter = IntentFilter(USB_PERMISSION_ACTION)
        ContextCompat.registerReceiver(
            context,
            permissionReceiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        receiverRegistered = true
    }

    private fun unregisterPermissionReceiver() {
        if (!receiverRegistered) return
        runCatching { context.unregisterReceiver(permissionReceiver) }
        receiverRegistered = false
    }

    private fun closePort() {
        synchronized(portLock) {
            runCatching { serialPort?.close() }
            serialPort = null
            runCatching { connection?.close() }
            connection = null
        }
    }

    private companion object {
        const val TAG = "LoraBearer"
        const val USB_PERMISSION_ACTION = "com.cairn.USB_PERMISSION"
        const val BAUD = 115200
        const val WRITE_TIMEOUT_MS = 2_000
        const val READ_TIMEOUT_MS = 200
        const val AT_REPLY_TIMEOUT_MS = 2_000L
        const val READ_BUF = 512

        fun meshIdToAddress(id: ByteArray): Int {
            if (id.size < 2) return 0
            return ((id[0].toInt() and 0xFF) shl 8) or (id[1].toInt() and 0xFF)
        }

        fun ByteArray.toHex(): String = joinToString("") { b ->
            "%02X".format(b.toInt() and 0xFF)
        }

        fun String.decodeHex(): ByteArray? {
            val s = if (length % 2 == 0) this else return null
            return try {
                ByteArray(s.length / 2) { i ->
                    s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
            } catch (_: NumberFormatException) {
                null
            }
        }
    }
}
