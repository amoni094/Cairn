package com.privacymesh.core.network

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.privacymesh.R
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.ReplayCache
import com.privacymesh.core.db.AppDatabase
import com.privacymesh.core.messaging.DraftQueue
import com.privacymesh.core.routing.LoopProbeDispatcher
import com.privacymesh.core.network.bearers.BleBearerManager
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.SecureLog
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.random.Random

/**
 * Mesh foreground service. Prefers [connectedDevice]; falls back to dataSync
 * and handles the API 35 6-hour dataSync timeout plus API 34+ onTimeout.
 */
@AndroidEntryPoint
class MeshDaemon : Service() {

    @Inject lateinit var reticulum: ReticulumBridge
    @Inject lateinit var bearers: BearerManager
    @Inject lateinit var announces: AnnounceHandler
    @Inject lateinit var keyManager: KeyManager
    @Inject lateinit var database: AppDatabase
    @Inject lateinit var preferences: MeshPreferences
    @Inject lateinit var replayCache: ReplayCache
    @Inject lateinit var inbound: InboundPacketHandler
    @Inject lateinit var draftQueue: DraftQueue
    @Inject lateinit var loopProbeDispatcher: LoopProbeDispatcher

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var restartAttempt = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
        startInForeground()
        keyManager.registerRotationListener(replayCache::wipeOnKeyRotation)
        scope.launch { bootWithBackoff() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startInForeground()
        return START_STICKY
    }

    override fun onTimeout(startId: Int) {
        SecureLog.w(TAG, "FGS onTimeout (API 34+); stopping")
        stopSelf()
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        SecureLog.w(TAG, "FGS onTimeout type=$fgsType")
        if (Build.VERSION.SDK_INT >= 35 &&
            fgsType == ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        ) {
            SecureLog.w(TAG, "dataSync 6h timeout on API 35")
        }
        stopSelf()
    }

    override fun onDestroy() {
        runBlocking(Dispatchers.IO) {
            val finished = withTimeoutOrNull(WIPE_TIMEOUT_MS) {
                runCatching { bearers.stopAll() }
                reticulum.shutdown()
                database.wipeWal()
                keyManager.wipeSessionKeys()
            }
            if (finished == null) {
                SecureLog.w(TAG, "wipe timed out after ${WIPE_TIMEOUT_MS}ms; continuing")
            }
        }
        scope.cancel()
        super.onDestroy()
    }

    private suspend fun bootWithBackoff() {
        preferences.awaitProfileLoaded()
        var delayMs = 1_000L
        while (true) {
            val started = runCatching {
                reticulum.start()
                replayCache.warmup()
                draftQueue.warmup()
                wireInbound()
                bearers.startAll()
                reticulum.announce()
                delay(Random.nextLong(500, 2_000))
                bearers.onBearerUp = { scope.launch { draftQueue.flushQueued() } }
                draftQueue.flushQueued()
            }
            if (started.isSuccess) {
                restartAttempt = 0
                updateNotification(preferences.profile())
                scope.launch { rotateMixKeyLoop() }
                scope.launch { sendSignedAnnounce() }
                scope.launch { loopProbeDispatcher.runForever() }
                val profile = preferences.profile()
                if (profile.usesCoverTraffic) {
                    // TODO: cover traffic emitter — required for mix anonymity against GPA; see Loopix paper § 4.3
                    SecureLog.w(
                        TAG,
                        "WARNING: cover traffic not implemented; MAX_PRIVACY does not defend against global passive adversary",
                    )
                }
                return
            }
            restartAttempt += 1
            SecureLog.w(TAG, "boot failed attempt=$restartAttempt; backing off")
            delay(delayMs + (delayMs * Random.nextDouble(0.0, 1.0)).toLong())
            delayMs = (delayMs * 2).coerceAtMost(60_000L)
        }
    }

    private suspend fun rotateMixKeyLoop() {
        while (true) {
            delay(MIX_ROTATE_MS)
            runCatching { keyManager.rotateMixKey() }
                .onFailure { SecureLog.w(TAG, "mix key rotation failed") }
            runCatching { sendSignedAnnounce() }
        }
    }

    private suspend fun sendSignedAnnounce() {
        val payload = announces.buildSigned(
            keys = keyManager,
            isMixCapable = true,
            isInternetCapable = false,
        ) ?: return
        bearers.sendOnAll(ByteArray(16), payload)
        reticulum.announce()
    }

    private fun wireInbound() {
        reticulum.onPacketReceived = { raw -> scope.launch { inbound.handle(raw) } }
        reticulum.onAnnounceReceived = { raw ->
            scope.launch { announces.onAnnounce(raw, BearerType.INTERNET_TCP) }
        }
        bearers.attachInbound { raw ->
            scope.launch {
                if (InboundPacketHandler.isOnionOrInner(raw)) inbound.handle(raw)
                else announces.onAnnounce(raw, BearerType.WIFI_LAN)
            }
        }
        (bearers.getBearer(BearerType.BLE) as? BleBearerManager)?.let { ble ->
            ble.onPacket = { raw ->
                scope.launch {
                    if (InboundPacketHandler.isOnionOrInner(raw)) inbound.handle(raw)
                    else announces.onAnnounce(raw, BearerType.BLE)
                }
            }
        }
    }

    private fun startInForeground() {
        val notification = buildNotification(preferences.cachedProfile)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            try {
                startForeground(
                    NOTIF_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
                )
            } catch (_: Exception) {
                startForeground(
                    NOTIF_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
                )
            }
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun updateNotification(profile: RoutingProfile) {
        notificationManager().notify(NOTIF_ID, buildNotification(profile))
    }

    private fun buildNotification(profile: RoutingProfile): Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_mesh)
            .setContentTitle(getString(R.string.notification_mesh_title))
            .setContentText(getString(R.string.notification_mesh_text, profile.displayName))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        notificationManager().createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel_mesh),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    private fun notificationManager(): NotificationManager =
        checkNotNull(getSystemService(NotificationManager::class.java))

    companion object {
        private const val TAG = "MeshDaemon"
        private const val CHANNEL_ID = "mesh_daemon"
        private const val NOTIF_ID = 7
        private const val MIX_ROTATE_MS = 4L * 3600_000L
        private const val WIPE_TIMEOUT_MS = 2_000L

        fun start(context: Context) {
            val intent = Intent(context, MeshDaemon::class.java)
            ContextCompat.startForegroundService(context, intent)
        }
    }
}
