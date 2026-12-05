package com.privacymesh.core.sos

import com.privacymesh.core.network.BearerManager
import com.privacymesh.core.network.ReticulumBridge
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.wipe
import kotlinx.coroutines.delay

/**
 * Burst-sends a 32-byte beacon. Encoding lives only on [EmergencyBeacon.toBytes];
 * this class does not re-pack fields. Cellular 000 is a user-initiated dialer
 * open via [EmergencyDialer]; this class never places a call itself.
 */
class SosTransmitter(
    private val reticulum: ReticulumBridge,
    private val bearers: BearerManager,
    private val dialer: EmergencyDialer,
) {
    suspend fun burst(beacon: EmergencyBeacon): AppResult<Unit> {
        var sent = 0
        repeat(BURST_COUNT) { i ->
            val payload = beacon.toBytes()
            when (val r = reticulum.send(BROADCAST_DEST, payload)) {
                is AppResult.Success -> sent++
                is AppResult.Failure -> SecureLog.w(TAG, "burst $i reticulum failed: ${r.message}")
            }
            if (bearers.sendOnAll(BROADCAST_DEST, payload) > 0) sent++
            payload.wipe()
            if (i < BURST_COUNT - 1) delay(BURST_GAP_MS)
        }
        return if (sent > 0) {
            AppResult.Success(Unit)
        } else {
            AppResult.Failure("all SOS bursts failed")
        }
    }

    fun openCellularDialer(): Boolean = dialer.openTripleZero()

    companion object {
        private const val TAG = "SosTransmitter"
        private const val BURST_COUNT = 3
        private const val BURST_GAP_MS = 500L
        private val BROADCAST_DEST = ByteArray(16)
    }
}
