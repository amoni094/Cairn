package com.privacymesh.core.network.bearers

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pManager
import android.os.Looper
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Wi-Fi Direct bearer. WifiP2pManager initialize + requestPeers.
 * ACCESS_FINE_LOCATION is declared only for this scan path.
 */
@Singleton
class WifiDirectBearerManager @Inject constructor(
    @ApplicationContext private val context: Context,
) : Bearer {
    override val type: BearerType = BearerType.WIFI_DIRECT

    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    private var manager: WifiP2pManager? = null
    private var channel: WifiP2pManager.Channel? = null

    @Volatile
    private var peers: List<WifiP2pDevice> = emptyList()

    private val peerListListener = WifiP2pManager.PeerListListener { peerList ->
        val list = peerList.deviceList.toList()
        peers = list
        SecureLog.d(TAG) { "P2P peer count=${list.size}" }
    }

    @SuppressLint("MissingPermission")
    override suspend fun start() {
        val p2p = context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
        if (p2p == null) {
            SecureLog.w(TAG, "WifiP2pManager unavailable")
            _isUp.value = false
            return
        }
        val ch = p2p.initialize(context, Looper.getMainLooper(), null)
        if (ch == null) {
            SecureLog.w(TAG, "WifiP2p channel init failed")
            manager = null
            channel = null
            _isUp.value = false
            return
        }
        manager = p2p
        channel = ch
        runCatching { p2p.requestPeers(ch, peerListListener) }
            .onFailure { err -> SecureLog.e(TAG, "requestPeers failed", err) }
        _isUp.value = true
        SecureLog.d(TAG) { "P2P channel initialized" }
    }

    override suspend fun stop() {
        val p2p = manager
        val ch = channel
        if (p2p != null && ch != null) {
            runCatching { p2p.removeGroup(ch, null) }
        }
        manager = null
        channel = null
        peers = emptyList()
        _isUp.value = false
    }

    private companion object {
        const val TAG = "WifiDirect"
    }
}
