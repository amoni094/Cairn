package com.privacymesh.core.network

import com.privacymesh.core.network.bearers.Bearer
import com.privacymesh.core.routing.BearerType
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Owns the active bearer set. Android injects BLE/Wi-Fi Direct/LAN/Tor;
 * desktop injects TCP LAN and Tor. Core never references platform APIs.
 */
class BearerManager(
    private val bearers: List<Bearer>,
) {
    private val _state = MutableStateFlow(ConnectionState.SEARCHING)
    val state: StateFlow<ConnectionState> = _state.asStateFlow()

    suspend fun startAll() {
        bearers.forEach { it.start() }
        refresh()
    }

    suspend fun stopAll() {
        bearers.forEach { it.stop() }
        _state.value = ConnectionState.OFFLINE
    }

    fun upBearers(): List<BearerType> = bearers.filter { it.isUp.value }.map { it.type }

    fun refresh() {
        val up = upBearers()
        _state.value = when {
            up.isEmpty() -> ConnectionState.OFFLINE
            up.any { it.isRf } -> ConnectionState.CONNECTED
            else -> ConnectionState.SEARCHING
        }
    }
}
