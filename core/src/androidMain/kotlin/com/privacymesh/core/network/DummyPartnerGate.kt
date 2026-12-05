package com.privacymesh.core.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager

actual class DummyPartnerGate(private val context: Context) {
    actual fun allowed(): Boolean {
        val bm = context.getSystemService(BatteryManager::class.java)
        val plugged = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_STATUS) !=
            BatteryManager.BATTERY_STATUS_DISCHARGING
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        val wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        val unmetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        return plugged && wifi && unmetered
    }
}
