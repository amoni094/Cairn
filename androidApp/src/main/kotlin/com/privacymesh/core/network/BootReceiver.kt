package com.privacymesh.core.network

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Restarts the mesh daemon after boot. MIX_CAPABLE announce is delayed inside
 * the daemon until the replay cache is warm (exponential backoff).
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        MeshDaemon.start(context)
    }
}
