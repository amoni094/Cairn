package com.privacymesh.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.privacymesh.R
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.network.BearerManager
import com.privacymesh.core.network.InboundPacketHandler
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.LoopProbeTracker
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.wipe
import com.privacymesh.tunnel.MeshTunnelEngine
import com.privacymesh.tunnel.TunnelConfig
import com.privacymesh.tunnel.TunWriter
import dagger.hilt.android.AndroidEntryPoint
import java.io.FileInputStream
import java.io.FileOutputStream
import javax.inject.Inject
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * System [VpnService] that intercepts device IPv4 traffic and feeds it to
 * [MeshTunnelEngine]. Bearer sockets stay on the physical path; this
 * process is excluded from the tunnel via [Builder.addDisallowedApplication].
 */
@AndroidEntryPoint
class MeshVpnService : VpnService() {

    @Inject lateinit var bearers: BearerManager
    @Inject lateinit var preferences: MeshPreferences
    @Inject lateinit var pathSelector: PathSelector
    @Inject lateinit var sphinx: SphinxLayer
    @Inject lateinit var tracker: MixCapableTracker
    @Inject lateinit var inboundHandler: InboundPacketHandler
    @Inject lateinit var keyManager: KeyManager
    @Inject lateinit var loopProbes: LoopProbeTracker

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val engine by lazy { MeshTunnelEngine(scope, preferences.cachedProfile) }
    private var tunFd: ParcelFileDescriptor? = null
    private var pumpJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
        startInForeground()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startInForeground()
        when (intent?.action) {
            ACTION_STOP -> {
                tearDown(VpnState.DISCONNECTED)
                stopSelf()
            }
            ACTION_START, null -> startTunnelIfNeeded()
        }
        return START_STICKY
    }

    override fun onRevoke() {
        SecureLog.w(TAG, "VPN revoked by system")
        tearDown(VpnState.DISCONNECTED)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        tearDown(VpnState.DISCONNECTED)
        scope.cancel()
        super.onDestroy()
    }

    private fun startTunnelIfNeeded() {
        if (tunFd != null) return
        VpnStateStore.write(this, VpnState.CONNECTING)
        val prepared = prepare(this)
        if (prepared != null) {
            SecureLog.w(TAG, "VPN not prepared; launching permission flow")
            VpnStateStore.write(this, VpnState.PERMISSION_REQUIRED)
            val permission = Intent(this, VpnPermissionActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(permission)
            stopSelf()
            return
        }
        val pfd = runCatching { buildTun() }.getOrNull()
        if (pfd == null) {
            SecureLog.w(TAG, "establish() returned null")
            VpnStateStore.write(this, VpnState.DISCONNECTED)
            stopSelf()
            return
        }
        tunFd = pfd
        pumpJob = scope.launch { runPumps(pfd) }
        VpnStateStore.write(this, VpnState.CONNECTED)
        updateNotification(preferences.cachedProfile)
        bearers.refresh()
    }

    private fun buildTun(): ParcelFileDescriptor? {
        val builder = Builder()
            .addAddress(TUN_ADDRESS, TUN_PREFIX_LEN)
            .addRoute(ROUTE_ALL, ROUTE_ALL_PREFIX)
            .addDnsServer(DNS_ADDRESS)
            .setMtu(
                if (preferences.cachedProfile == RoutingProfile.MAX_PRIVACY) {
                    TunnelConfig.MAX_PRIVACY_MTU
                } else {
                    MTU
                },
            )
            .setSession(SESSION_NAME)
            .setBlocking(false)
        runCatching { builder.addDisallowedApplication(packageName) }
        return builder.establish()
    }

    private suspend fun runPumps(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        engine.tunWriter = TunWriter { pkt ->
            withContext(Dispatchers.IO) {
                output.write(pkt)
                output.flush()
            }
        }
        engine.onFrameReady = { frame ->
            scope.launch {
                if (engine.routingProfile == RoutingProfile.MAX_PRIVACY) {
                    sphinxWrapAndSend(frame)
                } else {
                    // BALANCED / INTERNET_DOWN_RELAY: best-effort direct send, no Sphinx
                    bearers.sendOnAll(ByteArray(SphinxLayer.DEST_LEN), frame)
                }
            }
        }
        inboundHandler.bindEngine { frame -> engine.ingestFromMesh(frame) }
        try {
            tunReader(input)
        } finally {
            inboundHandler.unbindEngine()
            engine.onFrameReady = null
            engine.tunWriter = null
            runCatching { input.close() }
            runCatching { output.close() }
        }
    }

    private suspend fun sphinxWrapAndSend(frame: ByteArray) {
        // Build candidates from live mix tracker — same logic as DraftQueue.sendMaxPrivacy
        val peers = tracker.mixSet()
        if (peers.isEmpty()) {
            SecureLog.w(TAG, "MAX_PRIVACY: no mix peers; dropping frame")
            return // NEVER send plaintext on MAX_PRIVACY
        }
        val candidates = peers.map { peer ->
            PathSelector.CandidateHop(
                peer = peer,
                inboundBearer = peer.inboundBearer,
                estimatedRttMs = loopProbes.rttP99Ms(peer.meshId),
                loopFailRate = loopProbes.failRate(peer.meshId),
                geographicRegion = peer.jurisdiction ?: "UN",
                rfNeighbourhood = peer.rfNeighbourhood,
                inviteLineage = peer.inviteLineage,
            )
        }
        val path = pathSelector.select(
            profile = RoutingProfile.MAX_PRIVACY,
            candidates = candidates,
        )
        if (path is AppResult.Failure) {
            SecureLog.w(TAG, "MAX_PRIVACY: path selection failed; dropping frame: ${path.message}")
            return // NEVER send plaintext on MAX_PRIVACY
        }
        val selectedHops = (path as AppResult.Success).value.hops
        // Coerce to exactly SphinxLayer.HOPS; fewer hops = drop frame
        val mapped = selectedHops.map { hop ->
            SphinxLayer.MixHop(
                publicKey = hop.peer.mixPublicKey,
                destinationHash = hop.peer.meshId.copyOf(SphinxLayer.DEST_LEN),
                delayBucket = RoutingProfile.MAX_PRIVACY.sampleDelayBucket(),
            )
        }
        val hops = when {
            mapped.size > SphinxLayer.HOPS -> mapped.take(SphinxLayer.HOPS)
            mapped.size < SphinxLayer.HOPS -> {
                SecureLog.w(TAG, "MAX_PRIVACY: insufficient hops ${mapped.size}; dropping frame")
                return
            }
            else -> mapped
        }
        val ourMeshId = keyManager.meshId().getOrNull() ?: run {
            SecureLog.w(TAG, "MAX_PRIVACY: meshId unavailable; dropping frame")
            return
        }
        try {
            val firstHopDest = hops.first().destinationHash
            val routedHops = hops.mapIndexed { i, hop ->
                val dest = if (i < hops.size - 1) hops[i + 1].destinationHash else ourMeshId
                hop.copy(destinationHash = dest.copyOf(SphinxLayer.DEST_LEN))
            }
            // MTU guarantees the frame fits in one Sphinx payload
            val slices = listOf(frame)
            for (slice in slices) {
                when (val pkt = sphinx.wrap(routedHops, slice)) {
                    is AppResult.Success -> {
                        val wire = sphinx.encode(pkt.value)
                        bearers.send(firstHopDest, wire)
                    }
                    is AppResult.Failure -> {
                        SecureLog.w(TAG, "MAX_PRIVACY: sphinx.wrap failed; dropping slice: ${pkt.message}")
                        return
                    }
                }
            }
        } finally {
            ourMeshId.wipe()
        }
    }

    private suspend fun tunReader(input: FileInputStream) {
        val buffer = ByteArray(READ_BUFFER_SIZE)
        withContext(Dispatchers.IO) {
            while (isActive) {
                val n = runCatching { input.read(buffer) }.getOrElse { -1 }
                when {
                    n < 0 -> break
                    n == 0 -> delay(NON_BLOCKING_IDLE_MS)
                    else -> runCatching { engine.ingestFromTun(buffer.copyOf(n)) }
                        .onFailure { e -> SecureLog.e(TAG, "ingestFromTun error; dropping packet", e) }
                }
            }
        }
    }

    private fun tearDown(state: VpnState) {
        pumpJob?.cancel()
        pumpJob = null
        inboundHandler.unbindEngine()
        engine.onFrameReady = null
        engine.tunWriter = null
        runCatching { tunFd?.close() }
        tunFd = null
        VpnStateStore.write(this, state)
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
            .setContentTitle(getString(R.string.notification_vpn_title))
            .setContentText(getString(R.string.notification_vpn_text, profile.displayName))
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
                getString(R.string.notification_channel_vpn),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    private fun notificationManager(): NotificationManager =
        checkNotNull(getSystemService(NotificationManager::class.java))

    companion object {
        private const val TAG = "MeshVpnService"
        private const val CHANNEL_ID = "mesh_vpn"
        private const val NOTIF_ID = 13
        private const val TUN_ADDRESS = "10.13.37.2"
        private const val TUN_PREFIX_LEN = 24
        private const val ROUTE_ALL = "0.0.0.0"
        private const val ROUTE_ALL_PREFIX = 0
        private const val DNS_ADDRESS = "10.13.37.1"
        private const val MTU = 1500
        private const val SESSION_NAME = "PrivacyMesh"
        private const val READ_BUFFER_SIZE = 32767
        private const val NON_BLOCKING_IDLE_MS = 10L

        const val ACTION_START = "com.privacymesh.vpn.START"
        const val ACTION_STOP = "com.privacymesh.vpn.STOP"

        fun start(context: Context) {
            val prepare = prepare(context)
            if (prepare != null) {
                VpnStateStore.write(context, VpnState.PERMISSION_REQUIRED)
                val permission = Intent(context, VpnPermissionActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(permission)
                return
            }
            val intent = Intent(context, MeshVpnService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, MeshVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }
}
