package com.cairn.core.network

import com.cairn.core.crypto.SphinxLayer
import com.cairn.core.network.bearers.Bearer
import com.cairn.core.routing.BearerType
import com.cairn.core.routing.RoutingProfile
import com.cairn.core.util.SecureLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Owns the active bearer set. Android injects BLE/Wi-Fi Direct/LAN/Tor;
 * desktop injects TCP LAN and Tor. Core never references platform APIs.
 *
 * Connectivity is published on [state]. There is no other mutable bearer
 * registry — [bearers] is fixed at construction.
 */
class BearerManager(
    private val bearers: List<Bearer>,
    private val profileProvider: () -> RoutingProfile = { RoutingProfile.BALANCED },
    private val torAvailability: TorAvailability? = null,
    private val destHostLookup: (ByteArray) -> String? = { null },
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val _state = MutableStateFlow(ConnectionState.SEARCHING)
    val state: StateFlow<ConnectionState> = _state.asStateFlow()

    /** Fired from [refresh] when at least one bearer reports isUp. */
    var onBearerUp: (() -> Unit)? = null

    suspend fun startAll() {
        bearers.forEach { it.start() }
        refresh()
        // Watch for bearers that come up asynchronously (e.g. LoRa USB permission grant)
        bearers.forEach { bearer ->
            scope.launch {
                bearer.isUp.collect { up -> if (up) refresh() }
            }
        }
    }

    suspend fun stopAll() {
        bearers.forEach { it.stop() }
        _state.value = ConnectionState.OFFLINE
        scope.cancel()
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
        val profile = profileProvider()
        val destHost = destHostLookup(destination)
        val lan = destHost != null && WanAddress.isLanOrLoopback(destHost)
        val torUp = torAvailability?.isUp() == true
        val blockWan = profile == RoutingProfile.MAX_PRIVACY && !lan && !torUp
        var accepted = 0
        for (bearer in upNonTor()) {
            if (blockWan && bearer.type.isInternetOnly) continue
            if (trySend(bearer, destination, payload)) accepted += 1
        }
        if (blockWan && accepted == 0) {
            SecureLog.d(TAG) { "MAX_PRIVACY WAN blocked: Tor unavailable" }
        }
        return accepted
    }

    /**
     * Fail-over send: one bearer only, Balanced order Tor > internet > WiFi-LAN > BLE > WiFi-Direct.
     * Never transmits the same payload twice.
     *
     * MAX_PRIVACY + WAN dest + Tor down: drop (do not fall back to INTERNET_TCP).
     * BALANCED + Tor down: INTERNET_TCP is allowed.
     */
    suspend fun send(destination: ByteArray, payload: ByteArray): Boolean {
        val profile = profileProvider()
        val destHost = destHostLookup(destination)
        val lan = destHost != null && WanAddress.isLanOrLoopback(destHost)
        val torUp = torAvailability?.isUp() == true
        val blockWan = profile == RoutingProfile.MAX_PRIVACY && !lan && !torUp
        val up = upNonTor().sortedBy { b ->
            val i = BALANCED_PRIORITY.indexOf(b.type)
            if (i < 0) Int.MAX_VALUE else i
        }
        for (b in up) {
            if (blockWan && b.type.isInternetOnly) continue
            if (trySend(b, destination, payload)) return true
        }
        if (blockWan) {
            SecureLog.d(TAG) { "MAX_PRIVACY WAN blocked: Tor unavailable" }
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
        private const val TAG = "BearerManager"
        private val BALANCED_PRIORITY = listOf(
            BearerType.TOR_NON_AU,
            BearerType.INTERNET_TCP,
            BearerType.WIFI_LAN,
            BearerType.BLE,
            BearerType.WIFI_DIRECT,
            BearerType.LORA,
        )
    }
}
