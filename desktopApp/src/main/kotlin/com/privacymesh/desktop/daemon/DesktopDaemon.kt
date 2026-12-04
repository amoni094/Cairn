package com.privacymesh.desktop.daemon

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.network.AnnounceHandler
import com.privacymesh.core.network.BearerManager
import com.privacymesh.core.network.ReticulumBridge
import com.privacymesh.core.util.SecureLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * JVM background mesh loop. Not an Android Service; lifetime is the Compose
 * application. Uses structured concurrency — cancelled from [stop].
 */
class DesktopDaemon(
    private val reticulum: ReticulumBridge,
    private val bearers: BearerManager,
    private val announces: AnnounceHandler,
    private val keys: KeyManager,
) {
    private var scope: CoroutineScope? = null

    suspend fun start() {
        if (scope != null) return
        val started = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        scope = started
        reticulum.start()
        bearers.startAll()
        started.launch {
            SecureLog.i(TAG) { "desktop daemon running" }
        }
    }

    suspend fun stop() {
        bearers.stopAll()
        reticulum.shutdown()
        keys.wipeSessionKeys()
        scope?.cancel()
        scope = null
    }

    companion object {
        private const val TAG = "DesktopDaemon"
    }
}
