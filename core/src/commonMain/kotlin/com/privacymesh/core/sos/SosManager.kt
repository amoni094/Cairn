package com.privacymesh.core.sos

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.wipe
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Single-flight SOS. Battery < 5% refuses. Hold/confirm is a UI concern;
 * [confirmAndStart] refuses all-zero mesh identities.
 */
class SosManager(
    private val keyManager: KeyManager,
    private val transmitter: SosTransmitter,
    private val battery: BatteryReader,
) {
    enum class Channel { MESH, CELLULAR }

    data class LogEntry(val channel: Channel, val note: String)

    data class State(
        val active: Boolean = false,
        val awaitingConfirm: Boolean = false,
        val nextBurstInSec: Int = 0,
        val log: List<LogEntry> = emptyList(),
    )

    private val mutex = Mutex()
    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state.asStateFlow()

    @Volatile
    var lastSentAt: Long = 0L
        private set

    fun beginHold() {
        _state.value = _state.value.copy(awaitingConfirm = false)
    }

    fun updateHold(ms: Int) {
        if (ms >= HOLD_MS) {
            _state.value = _state.value.copy(awaitingConfirm = true)
        }
    }

    fun cancelHold() {
        _state.value = _state.value.copy(awaitingConfirm = false)
    }

    fun cancelActive() {
        _state.value = State()
    }

    /**
     * After the hold-confirm UI. Refuses missing or all-zero [meshId].
     */
    suspend fun confirmAndStart(meshId: ByteArray): AppResult<Unit> {
        if (!_state.value.awaitingConfirm) {
            return AppResult.Failure("SOS requires ${HOLD_MS}ms hold")
        }
        if (meshId.size != MESH_ID_LEN || meshId.all { it == 0.toByte() }) {
            return AppResult.Failure("refusing SOS with missing mesh identity")
        }
        _state.value = _state.value.copy(awaitingConfirm = false, active = true)
        return sendWithMeshId(meshId)
    }

    suspend fun send(): AppResult<Unit> {
        val meshId = when (val r = keyManager.meshId()) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return r
        }
        return try {
            sendWithMeshId(meshId)
        } finally {
            meshId.wipe()
        }
    }

    private suspend fun sendWithMeshId(meshId: ByteArray): AppResult<Unit> = mutex.withLock {
        if (battery.percent() < MIN_BATTERY_PERCENT) {
            return AppResult.Failure("battery too low for SOS")
        }
        val now = System.currentTimeMillis()
        if (now - lastSentAt < COOLDOWN_MS && lastSentAt != 0L) {
            return AppResult.Failure("SOS cooldown")
        }
        val beacon = EmergencyBeacon(
            latitude = null,
            longitude = null,
            altitude = null,
            timestampMs = now,
            messageHash = ByteArray(0),
            deviceId = meshId.copyOf(),
        )
        val result = transmitter.burst(beacon)
        beacon.deviceId.wipe()
        if (result is AppResult.Success) {
            lastSentAt = now
            transmitter.openCellularDialer()
            _state.value = _state.value.copy(
                log = _state.value.log + listOf(
                    LogEntry(Channel.MESH, "burst sent"),
                    LogEntry(Channel.CELLULAR, "dialer opened"),
                ),
            )
            SecureLog.i(TAG) { "SOS burst sent" }
        }
        return result
    }

    companion object {
        private const val TAG = "SosManager"
        private const val MIN_BATTERY_PERCENT = 5
        private const val COOLDOWN_MS = 30_000L
        private const val MESH_ID_LEN = 16
        const val HOLD_MS = 3_000
        const val WARNING =
            "False activation is a criminal offence. This abandons anonymity " +
                "and contacts Triple Zero (000) and nearby radios."
    }
}
