package com.privacymesh.core.network

import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.bearers.Bearer
import com.privacymesh.core.routing.BearerType
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Owns the active bearer set. Android injects BLE/Wi-Fi Direct/LAN/Tor;
 * desktop injects TCP LAN and Tor. Core never references platform APIs.
 *
 * Connectivity is published on [state]. There is no other mutable bearer
 * registry — [bearers] is fixed at construction.
 */
class BearerManager(
    private val bearers: List<Bearer>,
) {
    private val _state = MutableStateFlow(ConnectionState.SEARCHING)
    val state: StateFlow<ConnectionState> = _state.asStateFlow()

    /** Fired from [refresh] when at least one bearer reports isUp. */
    var onBearerUp: (() -> Unit)? = null

    suspend fun startAll() {
        bearers.forEach { it.start() }
        refresh()
    }

    suspend fun stopAll() {
        bearers.forEach { it.stop() }
        _state.value = ConnectionState.OFFLINE
    }

    fun attachInbound(handler: (ByteArray) -> Unit) {
        bearers.forEach { it.attachInbound { raw -> handler(SphinxLayer.unpadIncoming(raw)) } }
    }

    fun getBearer(type: BearerType): Bearer? = bearers.firstOrNull { it.type == type }

    /**
     * Fan-out to every bearer that reports up. Returns how many accepted the
     * frame. A stub that is "up" but cannot send returns false (not counted).
     */
    suspend fun sendOnAll(destination: ByteArray, payload: ByteArray): Int {
        var accepted = 0
        for (bearer in upNonTor()) {
            if (trySend(bearer, destination, payload)) accepted += 1
        }
        return accepted
    }

    /**
     * Fail-over send: one bearer only, Balanced order internet > WiFi-LAN > BLE > WiFi-Direct.
     * Never transmits the same payload twice.
     */
    suspend fun send(destination: ByteArray, payload: ByteArray): Boolean {
        val up = upNonTor().sortedBy { b ->
            val i = BALANCED_PRIORITY.indexOf(b.type)
            if (i < 0) Int.MAX_VALUE else i
        }
        for (b in up) {
            if (trySend(b, destination, payload)) return true
        }
        return false
    }

    fun upBearers(): List<BearerType> = bearers.filter { it.isUp.value }.map { it.type }

    fun refresh() {
        val up = upBearers()
        _state.value = when {
            up.isEmpty() -> ConnectionState.OFFLINE
            up.any { it.isRf } -> ConnectionState.CONNECTED
            else -> ConnectionState.SEARCHING
        }
        if (up.isNotEmpty()) {
            onBearerUp?.invoke()
        }
    }

    private fun upNonTor(): List<Bearer> =
        bearers.filter { it.isUp.value && it.canSend && it.type != BearerType.TOR_AU }

    private suspend fun trySend(bearer: Bearer, destination: ByteArray, payload: ByteArray): Boolean =
        runCatching { bearer.send(destination, SphinxLayer.padOutgoing(payload)) }.getOrDefault(false)

    companion object {
        private val BALANCED_PRIORITY = listOf(
            BearerType.TOR_NON_AU,
            BearerType.INTERNET_TCP,
            BearerType.WIFI_LAN,
            BearerType.BLE,
            BearerType.WIFI_DIRECT,
        )
    }
}
