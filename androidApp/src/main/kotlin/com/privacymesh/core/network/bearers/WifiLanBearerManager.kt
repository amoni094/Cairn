package com.privacymesh.core.network.bearers

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.util.SecureLog
import dagger.hilt.android.qualifiers.ApplicationContext
import java.security.SecureRandom
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Wi-Fi LAN / mDNS-style local discovery via NsdManager.
 */
@Singleton
class WifiLanBearerManager @Inject constructor(
    @ApplicationContext private val context: Context,
) : Bearer {
    override val type: BearerType = BearerType.WIFI_LAN
    /** NSD discovery only; data plane is TCP. Do not treat isUp as a transmit path. */
    override val canSend: Boolean = false

    private val _isUp = MutableStateFlow(false)
    override val isUp: StateFlow<Boolean> = _isUp.asStateFlow()

    private var nsdManager: NsdManager? = null
    private var registrationListener: NsdManager.RegistrationListener? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    @Volatile private var stopGen = 0

    override suspend fun start() {
        val nsd = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
        if (nsd == null) {
            SecureLog.w(TAG, "NsdManager unavailable")
            _isUp.value = false
            return
        }
        nsdManager = nsd
        val localGen = stopGen

        val suffix = ByteArray(2).also { SecureRandom().nextBytes(it) }
            .joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }
        val info = NsdServiceInfo().apply {
            serviceName = "PrivacyMesh-$suffix"
            serviceType = SERVICE_TYPE
            port = SERVICE_PORT
        }

        val reg = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) {
                if (localGen != stopGen) return
                _isUp.value = true
                SecureLog.d(TAG) { "NSD service registered" }
            }

            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                if (localGen != stopGen) return
                _isUp.value = false
                SecureLog.w(TAG, "NSD registration failed")
            }

            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {
                if (localGen != stopGen) return
                _isUp.value = false
            }

            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                if (localGen != stopGen) return
                SecureLog.w(TAG, "NSD unregistration failed")
            }
        }
        registrationListener = reg
        runCatching { nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, reg) }
            .onFailure { err ->
                SecureLog.e(TAG, "registerService failed", err)
                _isUp.value = false
            }

        val disc = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {
                if (localGen != stopGen) return
                SecureLog.d(TAG) { "NSD discovery started" }
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (localGen != stopGen) return
                SecureLog.d(TAG) { "discovered NSD service type=${serviceInfo.serviceType}" }
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                if (localGen != stopGen) return
                SecureLog.d(TAG) { "NSD service lost" }
            }

            override fun onDiscoveryStopped(serviceType: String) {
                if (localGen != stopGen) return
                SecureLog.d(TAG) { "NSD discovery stopped" }
            }

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                if (localGen != stopGen) return
                SecureLog.w(TAG, "NSD startDiscovery failed")
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                if (localGen != stopGen) return
                SecureLog.w(TAG, "NSD stopDiscovery failed")
            }
        }
        discoveryListener = disc
        runCatching { nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, disc) }
            .onFailure { err -> SecureLog.e(TAG, "discoverServices failed", err) }
    }

    override suspend fun stop() {
        stopGen += 1
        val nsd = nsdManager
        val reg = registrationListener
        val disc = discoveryListener
        if (nsd != null && reg != null) {
            runCatching { nsd.unregisterService(reg) }
        }
        if (nsd != null && disc != null) {
            runCatching { nsd.stopServiceDiscovery(disc) }
        }
        registrationListener = null
        discoveryListener = null
        nsdManager = null
        _isUp.value = false
    }

    private companion object {
        const val TAG = "WifiLan"
        const val SERVICE_TYPE = "_privacymesh._tcp"
        const val SERVICE_PORT = 7788
    }
}
