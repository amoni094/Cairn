package com.privacymesh.core.network.bearers

import com.privacymesh.core.routing.BearerType
import kotlinx.coroutines.flow.StateFlow

/**
 * One radio or overlay interface. Implementations that talk to Android APIs
 * are stubs until device testing; they must not crash without hardware.
 */
interface Bearer {
    val type: BearerType
    val isUp: StateFlow<Boolean>
    /**
     * False when this bearer cannot transmit (e.g. BLE scan-only).
     * [BearerManager.send]/[BearerManager.sendOnAll] skip bearers with canSend=false.
     */
    val canSend: Boolean get() = true
    suspend fun start()
    suspend fun stop()

    /**
     * Send [payload] toward [destination] (16-byte mesh id). Default is fail-closed:
     * stubs that never transmit return false so [BearerManager.sendOnAll] does not
     * report a silent success.
     */
    suspend fun send(destination: ByteArray, payload: ByteArray): Boolean = false

    /** Optional inbound frames (TCP/UDP bearers). RF stubs ignore. */
    fun attachInbound(handler: (ByteArray) -> Unit) {}
}
