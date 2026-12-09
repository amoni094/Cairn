package com.cairn.desktop.bearers

import com.cairn.core.network.bearers.Bearer
import com.cairn.core.network.bearers.LoraFragmenter
import com.cairn.core.routing.BearerType
import com.cairn.core.util.SecureLog
import com.fazecast.jSerialComm.SerialPort
import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

sealed interface LoraHardware {
    data class AtSerial(val port: SerialPort) : LoraHardware
    data class SpiGpio(val fd: Int) : LoraHardware
}

internal interface LibC : Library {
    fun open(path: String, flags: Int): Int
    fun close(fd: Int): Int
    fun ioctl(fd: Int, request: Long, arg: Memory): Int
}

/**
 * Desktop LoRa bearer. Prefers a USB AT modem (RYLR-style), else Linux
 * spidev0.0 SX1276 register access. No hardware → start() is a no-op and
 * isUp stays false.
 */
class LoraBearerManager(
    private val hardware: LoraHardware?,
) : Bearer {
    override val type: BearerType = BearerType.LORA

    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    @Volatile
    private var inbound: ((ByteArray) -> Unit)? = null

    private var scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycle = Mutex()
    private val radio = Mutex()
    private val atReplies = Channel<String>(Channel.UNLIMITED)

    @Volatile
    private var localAddr: Int = 0

    @Volatile
    private var spiFd: Int = (hardware as? LoraHardware.SpiGpio)?.fd ?: -1

    fun configure(localMeshId: ByteArray) {
        if (localMeshId.size >= 2) {
            localAddr = ((localMeshId[0].toInt() and 0xFF) shl 8) or
                (localMeshId[1].toInt() and 0xFF)
        }
    }

    override fun attachInbound(handler: (ByteArray) -> Unit) {
        inbound = handler
    }

    override suspend fun start() = withContext(Dispatchers.IO) {
        lifecycle.withLock {
            if (_isUp.value) return@withLock
            val hw = hardware
            if (hw == null) {
                SecureLog.w(TAG, "LoRa hardware not detected")
                return@withLock
            }
            try {
                when (hw) {
                    is LoraHardware.AtSerial -> startAt(hw.port)
                    is LoraHardware.SpiGpio -> startSpi()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                SecureLog.w(TAG, "LoRa start failed")
                _isUp.value = false
            }
        }
    }

    override suspend fun stop() = withContext(Dispatchers.IO) {
        lifecycle.withLock {
            _isUp.value = false
            inbound = null
            scope.cancel()
            when (val hw = hardware) {
                is LoraHardware.AtSerial -> runCatching { hw.port.closePort() }
                is LoraHardware.SpiGpio -> {
                    // Take radio lock AFTER scope cancel so any in-flight ioctl
                    // completes (scope cancellation interrupts the coroutine at
                    // the next suspension point, not mid-ioctl).
                    radio.withLock {
                        val fd = spiFd
                        spiFd = -1
                        if (fd >= 0) runCatching { libC.close(fd) }
                    }
                }
                null -> Unit
            }
            scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        }
    }

    override suspend fun send(destination: ByteArray, payload: ByteArray): Boolean =
        withContext(Dispatchers.IO) {
            if (!_isUp.value) return@withContext false
            if (destination.size < 2) return@withContext false
            val fragments = LoraFragmenter.fragment(destination, payload)
            if (fragments.isEmpty()) return@withContext false
            radio.withLock {
                when (hardware) {
                    is LoraHardware.AtSerial -> sendAt(hardware.port, destination, fragments)
                    is LoraHardware.SpiGpio -> sendSpi(fragments)
                    null -> false
                }
            }
        }

    private fun startAt(port: SerialPort) {
        if (!port.openPort()) {
            SecureLog.w(TAG, "LoRa serial open failed")
            return
        }
        port.setBaudRate(115200)
        port.setNumDataBits(8)
        port.setNumStopBits(1)
        port.setParity(0)
        port.setComPortTimeouts(SerialPort.TIMEOUT_READ_SEMI_BLOCKING, 200, 0)
        val commands = listOf(
            "AT+ADDRESS=$localAddr",
            "AT+NETWORKID=18",
            "AT+BAND=915000000",
            "AT+CRFOP=22",
            "AT+PARAMETER=9,7,1,12",
        )
        for (cmd in commands) {
            if (!atCommandBlocking(port, cmd)) {
                SecureLog.w(TAG, "LoRa AT configure failed")
                runCatching { port.closePort() }
                return
            }
        }
        scope.launch { atReadLoop(port) }
        _isUp.value = true
        SecureLog.i(TAG) { "LoRa AT bearer up" }
    }

    private fun startSpi() {
        val fd = libC.open(SPIDEV, O_RDWR)
        if (fd < 0) {
            SecureLog.w(TAG, "LoRa SPI open failed")
            return
        }
        spiFd = fd
        try {
            spiInit(fd)
        } catch (e: Exception) {
            SecureLog.w(TAG, "LoRa SPI init failed: ${e.message}")
            spiFd = -1
            libC.close(fd)
            return
        }
        scope.launch { spiPollLoop(fd) }
        _isUp.value = true
        SecureLog.i(TAG) { "LoRa SPI bearer up" }
    }

    private fun atCommandBlocking(port: SerialPort, cmd: String): Boolean {
        drainInput(port)
        val bytes = "$cmd\r\n".toByteArray(Charsets.US_ASCII)
        if (port.writeBytes(bytes, bytes.size) != bytes.size) return false
        val deadline = System.currentTimeMillis() + AT_TIMEOUT_MS
        val acc = StringBuilder()
        val tmp = ByteArray(256)
        while (System.currentTimeMillis() < deadline) {
            val n = runCatching { port.inputStream.read(tmp) }.getOrDefault(-1)
            if (n > 0) {
                acc.append(String(tmp, 0, n, Charsets.US_ASCII))
                val text = acc.toString()
                if (text.contains("OK")) return true
                if (text.contains("ERR")) return false
            }
        }
        return false
    }

    private suspend fun atReadLoop(port: SerialPort) {
        val job = scope
        val tmp = ByteArray(256)
        val line = StringBuilder()
        while (job.isActive) {
            val n = try {
                port.inputStream.read(tmp)
            } catch (_: Exception) {
                if (job.isActive) SecureLog.w(TAG, "LoRa serial read error")
                break
            }
            if (n < 0) break
            if (n == 0) continue
            for (i in 0 until n) {
                val c = tmp[i].toInt().toChar()
                if (c == '\n') {
                    handleAtLine(line.toString().trim('\r', '\n', ' '))
                    line.clear()
                } else {
                    line.append(c)
                }
            }
        }
    }

    private fun handleAtLine(line: String) {
        if (line.isEmpty()) return
        if (line.startsWith("+RCV=")) {
            val data = parseRcvHex(line) ?: return
            deliver(data)
            return
        }
        atReplies.trySend(line)
    }

    private fun parseRcvHex(line: String): ByteArray? {
        val body = line.removePrefix("+RCV=")
        val fields = body.split(',')
        if (fields.size < 3) return null
        return hexToBytes(fields[2])
    }

    private suspend fun sendAt(
        port: SerialPort,
        destination: ByteArray,
        fragments: List<ByteArray>,
    ): Boolean {
        val destAddr = ((destination[0].toInt() and 0xFF) shl 8) or
            (destination[1].toInt() and 0xFF)
        for (frag in fragments) {
            drainAtReplies()
            val hex = bytesToHex(frag)
            val cmd = "AT+SEND=$destAddr,${hex.length},$hex\r\n"
            val bytes = cmd.toByteArray(Charsets.US_ASCII)
            if (port.writeBytes(bytes, bytes.size) != bytes.size) return false
            if (!awaitAtOk()) return false
        }
        return true
    }

    private fun drainAtReplies() {
        while (true) {
            val r = atReplies.tryReceive()
            if (r.isFailure) break
        }
    }

    private suspend fun awaitAtOk(): Boolean {
        val deadline = System.nanoTime() + AT_TIMEOUT_MS * 1_000_000L
        while (true) {
            val remainingMs = ((deadline - System.nanoTime()) / 1_000_000L).coerceAtLeast(1L)
            val line = withTimeoutOrNull(remainingMs) { atReplies.receive() } ?: return false
            if (line.contains("OK")) return true
            if (line.contains("ERR")) return false
        }
    }

    private fun spiInit(fd: Int) {
        writeReg(fd, REG_OP_MODE, MODE_LORA_SLEEP)
        Thread.sleep(10)
        // Verify chip identity — RegVersion (0x42) must read 0x12 on SX1276
        val ver = readReg(fd, REG_VERSION)
        check(ver == 0x12) { "SX1276 RegVersion mismatch: 0x${ver.toString(16)} (expected 0x12)" }
        writeReg(fd, REG_OP_MODE, MODE_LORA_STANDBY)
        writeReg(fd, REG_FRF_MSB, 0xE4)
        writeReg(fd, REG_FRF_MID, 0xC0)
        writeReg(fd, REG_FRF_LSB, 0x00)
        writeReg(fd, REG_PA_CONFIG, 0xFF)
        writeReg(fd, REG_MODEM_CONFIG_1, 0x72)
        writeReg(fd, REG_MODEM_CONFIG_2, 0x94)
        writeReg(fd, REG_PREAMBLE_MSB, 0x00)
        writeReg(fd, REG_PREAMBLE_LSB, 0x0C)
        writeReg(fd, REG_FIFO_TX_BASE, 0x00)
        writeReg(fd, REG_FIFO_RX_BASE, 0x00)
        writeReg(fd, REG_FIFO_ADDR_PTR, 0x00)
        writeReg(fd, REG_IRQ_FLAGS, 0xFF)
        writeReg(fd, REG_OP_MODE, MODE_LORA_RX_CONT)
    }

    private suspend fun spiPollLoop(fd: Int) {
        val job = scope
        while (job.isActive) {
            delay(SPI_POLL_MS)
            if (spiFd < 0) break
            try {
                radio.withLock {
                    val flags = readReg(fd, REG_IRQ_FLAGS)
                    if (flags and IRQ_CRC_ERROR != 0) {
                        writeReg(fd, REG_IRQ_FLAGS, 0xFF)
                        return@withLock
                    }
                    if (flags and IRQ_RX_DONE == 0) return@withLock
                    val n = readReg(fd, REG_RX_NB_BYTES)
                    val current = readReg(fd, REG_FIFO_RX_CURRENT)
                    writeReg(fd, REG_FIFO_ADDR_PTR, current)
                    val raw = ByteArray(n) { readReg(fd, REG_FIFO).toByte() }
                    writeReg(fd, REG_IRQ_FLAGS, 0xFF)
                    deliver(raw)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                if (job.isActive) SecureLog.w(TAG, "LoRa SPI poll error")
            }
        }
    }

    private suspend fun sendSpi(fragments: List<ByteArray>): Boolean {
        val fd = spiFd
        if (fd < 0) return false
        for (frag in fragments) {
            writeReg(fd, REG_OP_MODE, MODE_LORA_STANDBY)
            writeReg(fd, REG_FIFO_ADDR_PTR, 0x00)
            for (b in frag) {
                writeReg(fd, REG_FIFO, b.toInt() and 0xFF)
            }
            writeReg(fd, REG_PAYLOAD_LENGTH, frag.size)
            writeReg(fd, REG_IRQ_FLAGS, 0xFF)
            writeReg(fd, REG_OP_MODE, MODE_LORA_TX)
            var done = false
            var waits = 0
            while (waits < TX_POLL_MAX) {
                delay(SPI_POLL_MS)
                if (readReg(fd, REG_IRQ_FLAGS) and IRQ_TX_DONE != 0) {
                    done = true
                    break
                }
                waits++
            }
            writeReg(fd, REG_IRQ_FLAGS, 0xFF)
            writeReg(fd, REG_OP_MODE, MODE_LORA_RX_CONT)
            if (!done) return false
        }
        return true
    }

    private fun deliver(raw: ByteArray) {
        val assembled = LoraFragmenter.ingest(raw) ?: return
        inbound?.invoke(assembled.second)
    }

    private fun readReg(fd: Int, reg: Int): Int {
        // SX1276: wnr=0 (bit 7 clear) for read
        val rx = spiXfer(fd, byteArrayOf((reg and 0x7F).toByte(), 0))
        return rx[1].toInt() and 0xFF
    }

    private fun writeReg(fd: Int, reg: Int, value: Int) {
        // SX1276: wnr=1 (bit 7 set) for write
        spiXfer(fd, byteArrayOf((reg or 0x80).toByte(), value.toByte()))
    }

    private fun spiXfer(fd: Int, tx: ByteArray): ByteArray {
        val txMem = Memory(tx.size.toLong()).also { it.write(0, tx, 0, tx.size) }
        val rxMem = Memory(tx.size.toLong())
        val xfer = Memory(64)
        xfer.setLong(0, Pointer.nativeValue(txMem))
        xfer.setLong(8, Pointer.nativeValue(rxMem))
        xfer.setInt(16, tx.size)
        xfer.setInt(20, SPI_SPEED_HZ)
        xfer.setShort(24, 0)
        xfer.setByte(26, 8)
        val rc = libC.ioctl(fd, SPI_IOC_MESSAGE_1, xfer)
        if (rc < 0) error("spi ioctl failed")
        val rx = ByteArray(tx.size)
        rxMem.read(0, rx, 0, tx.size)
        return rx
    }

    private fun drainInput(port: SerialPort) {
        runCatching {
            val n = port.inputStream.available()
            if (n > 0) port.inputStream.skip(n.toLong())
        }
    }

    companion object {
        private const val TAG = "LoraBearer"
        private const val SPIDEV = "/dev/spidev0.0"
        private const val O_RDWR = 2
        private const val AT_TIMEOUT_MS = 2_000L
        private const val SPI_POLL_MS = 50L
        private const val TX_POLL_MAX = 100
        private const val SPI_SPEED_HZ = 1_000_000
        private const val SPI_IOC_MESSAGE_1 = 0x40206B00L

        private const val REG_FIFO = 0x00
        private const val REG_OP_MODE = 0x01
        private const val REG_FRF_MSB = 0x06
        private const val REG_FRF_MID = 0x07
        private const val REG_FRF_LSB = 0x08
        private const val REG_PA_CONFIG = 0x09
        private const val REG_FIFO_ADDR_PTR = 0x0D
        private const val REG_FIFO_TX_BASE = 0x0E
        private const val REG_FIFO_RX_BASE = 0x0F
        private const val REG_FIFO_RX_CURRENT = 0x10
        private const val REG_IRQ_FLAGS = 0x12
        private const val REG_RX_NB_BYTES = 0x13
        private const val REG_VERSION = 0x42
        private const val REG_MODEM_CONFIG_1 = 0x1D
        private const val REG_MODEM_CONFIG_2 = 0x1E
        private const val REG_PREAMBLE_MSB = 0x20
        private const val REG_PREAMBLE_LSB = 0x21
        private const val REG_PAYLOAD_LENGTH = 0x22

        private const val MODE_LORA_SLEEP = 0x80
        private const val MODE_LORA_STANDBY = 0x81
        private const val MODE_LORA_TX = 0x83
        private const val MODE_LORA_RX_CONT = 0x85

        private const val IRQ_TX_DONE = 0x08
        private const val IRQ_CRC_ERROR = 0x20
        private const val IRQ_RX_DONE = 0x40

        private val libC: LibC by lazy { Native.load("c", LibC::class.java) }

        fun create(): LoraBearerManager {
            val port = runCatching {
                SerialPort.getCommPorts().firstOrNull { p ->
                    val sys = p.systemPortName.orEmpty()
                    val desc = p.descriptivePortName.orEmpty()
                    sys.contains("ttyUSB") ||
                        sys.contains("ttyACM") ||
                        desc.contains("CH340") ||
                        desc.contains("CP210") ||
                        desc.contains("FTDI") ||
                        desc.contains("PL2303")
                }
            }.getOrNull()
            if (port != null) return LoraBearerManager(LoraHardware.AtSerial(port))
            if (File(SPIDEV).exists()) return LoraBearerManager(LoraHardware.SpiGpio(-1))
            return LoraBearerManager(null)
        }

        private fun bytesToHex(data: ByteArray): String {
            val hex = "0123456789ABCDEF"
            val out = CharArray(data.size * 2)
            for (i in data.indices) {
                val v = data[i].toInt() and 0xFF
                out[i * 2] = hex[v ushr 4]
                out[i * 2 + 1] = hex[v and 0x0F]
            }
            return String(out)
        }

        private fun hexToBytes(hex: String): ByteArray? {
            val h = hex.trim()
            if (h.length < 2 || h.length % 2 != 0) return null
            return try {
                ByteArray(h.length / 2) { i ->
                    h.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
            } catch (_: NumberFormatException) {
                null
            }
        }
    }
}
