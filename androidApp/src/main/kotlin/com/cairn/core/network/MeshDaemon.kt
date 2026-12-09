package com.cairn.core.network

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.cairn.R
import com.cairn.core.crypto.KeyManager
import com.cairn.core.crypto.ReplayCache
import com.cairn.core.db.AppDatabase
import com.cairn.core.messaging.DraftQueue
import com.cairn.core.routing.LoopProbeDispatcher
import com.cairn.core.network.bearers.BleBearerManager
import com.cairn.core.network.bearers.LoraBearerManager
import com.cairn.core.routing.BearerType
import com.cairn.core.routing.RoutingProfile
import com.cairn.core.routing.RoutingProfileState
import com.cairn.core.routing.RoutingTable
import com.cairn.core.util.AppResult
import com.cairn.core.util.SecureLog
import com.cairn.core.util.wipe
import io.ktor.client.HttpClient
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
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
    @Inject lateinit var coverTraffic: CoverTrafficEmitter
    @Inject lateinit var tracker: MixCapableTracker
    @Inject lateinit var torAvailability: TorAvailability
    @Inject lateinit var loraBearerManager: LoraBearerManager

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var rendezvousHttp: HttpClient? = null
    private var restartAttempt = 0
    private lateinit var powerManager: PowerManager
    private var profileState = RoutingProfileState(RoutingProfile.BALANCED)
    private var batterySaverRegistered = false
    private val batterySaverReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val saving = powerManager.isPowerSaveMode
            profileState = profileState.copy(batterySaverMode = saving)
            coverTraffic.updateProfile(profileState)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        live = this
        ensureChannel()
        startInForeground()
        powerManager = checkNotNull(getSystemService(PowerManager::class.java))
        profileState = RoutingProfileState(
            profile = preferences.cachedProfile,
            batterySaverMode = powerManager.isPowerSaveMode,
        )
        coverTraffic.updateProfile(profileState)
        val filter = IntentFilter(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
        ContextCompat.registerReceiver(this, batterySaverReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        batterySaverRegistered = true
        keyManager.registerRotationListener(replayCache::wipeOnKeyRotation)
        scope.launch { bootWithBackoff() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startInForeground()
        if (intent?.action == ACTION_ROTATE_IDENTITY) {
            scope.launch { rotateIdentity() }
        }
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
        if (live === this) live = null
        if (batterySaverRegistered) {
            runCatching { unregisterReceiver(batterySaverReceiver) }
            batterySaverRegistered = false
        }
        runBlocking(Dispatchers.IO) {
            val finished = withTimeoutOrNull(WIPE_TIMEOUT_MS) {
                runCatching { bearers.stopAll() }
                runCatching { reticulum.shutdown() }
                runCatching { database.wipeWal() }
                runCatching { keyManager.wipeSessionKeys() }
            }
            if (finished == null) {
                SecureLog.w(TAG, "wipe timed out after ${WIPE_TIMEOUT_MS}ms; continuing")
            }
        }
        scope.cancel()
        loopProbeDispatcher.stop()
        runCatching { rendezvousHttp?.close() }
        rendezvousHttp = null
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
                // Pass mesh identity to LoRa bearer so it can set its AT+ADDRESS
                val meshIdResult = keyManager.meshId()
                if (meshIdResult is com.cairn.core.util.AppResult.Success) {
                    loraBearerManager.configure(meshIdResult.value)
                }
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
                val relay = preferences.meshRelay.first()
                profileState = profileState.copy(profile = profile, isMixRelay = relay)
                coverTraffic.updateProfile(profileState)
                if (profile.usesCoverTraffic || relay) {
                    scope.launch { coverTraffic.runForever() }
                }
                if (profile.rendezvousUrl != null) {
                    scope.launch { rendezvousLoop() }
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

    private suspend fun rendezvousLoop() {
        rendezvousTick()
        while (true) {
            delay(RendezvousClient.REFRESH_INTERVAL_MS)
            rendezvousTick()
        }
    }

    private suspend fun rendezvousTick() {
        val profile = preferences.profile()
        val url = profile.rendezvousUrl ?: return
        val meshHex = keyManager.meshId().getOrNull()?.let { RoutingTable.meshIdToHex(it) } ?: return
        val ep = torAvailability.endpoint()
        rendezvousHttp?.close()
        val http = createRendezvousHttpClient(ep).also { rendezvousHttp = it }
        val socks = ep?.let { TorSocksClient(it.host, it.port) }
        val client = RendezvousClient(
            serverUrl = url,
            httpClient = http,
            torAvailability = torAvailability,
            profile = profile,
            torSocks = socks,
            httpFactory = ::createRendezvousHttpClient,
            keyManager = keyManager,
        )
        runCatching {
            client.refreshInto(tracker, meshHex, LocalListenAddresses.current())
        }.onFailure { SecureLog.w(TAG, "rendezvous refresh failed") }
    }

    private suspend fun sendSignedAnnounce() {
        val seed = keyManager.identitySeed().getOrNull() ?: return
        try {
            val mixPk = keyManager.mixX25519Public()
            val day = AnnounceHandler.epochDay()
            val payload = announces.buildV3(seed, mixPk, day)
            bearers.sendOnAll(ByteArray(16), payload)
            if (preferences.internetRelay.first()) {
                bearers.sendOnAll(ByteArray(16), announces.buildV3ExitAdvert(seed, mixPk, day))
            }
        } finally {
            seed.wipe()
        }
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

    /**
     * Identity rotation breaks linkability to past announces but does not unlink
     * old announces already recorded by passive observers.
     */
    suspend fun rotateIdentity(): AppResult<Unit> {
        val result = keyManager.rotateIdentity()
        if (result is AppResult.Success) {
            sendSignedAnnounce()
            // Re-derive LoRa AT address for the new mesh identity
            val meshIdResult = keyManager.meshId()
            if (meshIdResult is AppResult.Success) {
                loraBearerManager.configure(meshIdResult.value)
            }
        }
        return result
    }

    private fun notificationManager(): NotificationManager =
        checkNotNull(getSystemService(NotificationManager::class.java))

    companion object {
        private const val TAG = "MeshDaemon"
        private const val CHANNEL_ID = "mesh_daemon"
        private const val NOTIF_ID = 7
        private const val MIX_ROTATE_MS = 4L * 3600_000L
        private const val WIPE_TIMEOUT_MS = 2_000L
        const val ACTION_ROTATE_IDENTITY = "com.cairn.action.ROTATE_IDENTITY"

        @Volatile
        private var live: MeshDaemon? = null

        fun instance(): MeshDaemon? = live

        fun start(context: Context) {
            val intent = Intent(context, MeshDaemon::class.java)
            ContextCompat.startForegroundService(context, intent)
        }

        fun requestRotateIdentity(context: Context) {
            val intent = Intent(context, MeshDaemon::class.java).setAction(ACTION_ROTATE_IDENTITY)
            ContextCompat.startForegroundService(context, intent)
        }
    }
}
