package com.privacymesh.core.sos

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.wipe
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Single-flight SOS. Battery < 5% refuses. Confirmation is a UI concern.
 */
class SosManager(
    private val keyManager: KeyManager,
    private val transmitter: SosTransmitter,
    private val battery: BatteryReader,
) {
    private val mutex = Mutex()

    @Volatile
    var lastSentAt: Long = 0L
        private set

    suspend fun send(): AppResult<Unit> = mutex.withLock {
        if (battery.percent() < MIN_BATTERY_PERCENT) {
            return AppResult.Failure("battery too low for SOS")
        }
        val now = System.currentTimeMillis()
        if (now - lastSentAt < COOLDOWN_MS && lastSentAt != 0L) {
            return AppResult.Failure("SOS cooldown")
        }
        val meshId = when (val r = keyManager.meshId()) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return r
        }
        val beacon = EmergencyBeacon(senderMeshId = meshId, timestamp = now)
        val result = transmitter.burst(beacon)
        meshId.wipe()
        if (result is AppResult.Success) {
            lastSentAt = now
            SecureLog.i(TAG) { "SOS burst sent" }
        }
        return result
    }

    companion object {
        private const val TAG = "SosManager"
        private const val MIN_BATTERY_PERCENT = 5
        private const val COOLDOWN_MS = 30_000L
    }
}
