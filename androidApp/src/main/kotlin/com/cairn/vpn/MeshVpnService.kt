package com.cairn.vpn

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
import com.cairn.R
import com.cairn.core.crypto.KeyManager
import com.cairn.core.crypto.SphinxLayer
import com.cairn.core.messaging.SphinxEgress
import com.cairn.core.network.BearerManager
import com.cairn.core.network.InboundPacketHandler
import com.cairn.core.network.MeshPreferences
import com.cairn.core.network.MixCapableTracker
import com.cairn.core.routing.PathSelector
import com.cairn.core.routing.LoopProbeTracker
import com.cairn.core.routing.RoutingProfile
import com.cairn.core.util.SecureLog
import com.cairn.tunnel.MeshTunnelEngine
import com.cairn.tunnel.TunnelConfig
import com.cairn.tunnel.TunWriter
import dagger.hilt.android.AndroidEntryPoint
import java.io.FileInputStream
import java.io.FileOutputStream
import javax.inject.Inject
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * System [VpnService] that intercepts device IPv4 traffic and feeds it to
 * [MeshTunnelEngine]. DNS queries to [DNS_ADDRESS] are answered in-process
 * (*.cairn.mesh → mesh DNS IP; other names NXDOMAIN; no leak to the real resolver).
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
    private var engine: MeshTunnelEngine? = null
    private val egressFrames = Channel<ByteArray>(EGRESS_CAPACITY, BufferOverflow.DROP_OLDEST)
    private var tunFd: ParcelFileDescriptor? = null
    private var pumpJob: Job? = null
    private var egressJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
        startInForeground()
        // Collect routeProposalFlow here (process-scoped, lives with the Service)
        // AND in VpnViewModel (UI-scoped, for display). MeshVpnService is the
        // fail-safe owner: it auto-approves when requireApproval=false and fails
        // closed when true and the UI is not alive to respond.
        scope.launch {
            pathSelector.routeProposalFlow.collect { proposal ->
                if (!proposal.requireApproval) {
                    proposal.approval.complete(true)
                }
                // When requireApproval=true, VpnViewModel's collector completes the
                // approval. If the ViewModel is dead, the approval times out in
                // PathSelector.awaitApproval (approvalTimeoutMs) and fails closed.
                // Do not complete(false) here — that would race the ViewModel.
            }
        }
        egressJob = scope.launch { drainEgress() }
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
        egressFrames.close()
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
        scope.launch {
            val pfd = runCatching { buildTun() }.getOrNull()
            if (pfd == null) {
                SecureLog.w(TAG, "establish() returned null")
                VpnStateStore.write(this@MeshVpnService, VpnState.DISCONNECTED)
                stopSelf()
                return@launch
            }
            if (tunFd != null) {
                runCatching { pfd.close() }
                return@launch
            }
            val liveEngine = MeshTunnelEngine(
                scope = scope,
                profile = preferences.cachedProfile,
                bearerManager = bearers,
                pathSelector = pathSelector,
            )
            engine = liveEngine
            tunFd = pfd
            pumpJob = scope.launch { runPumps(pfd, liveEngine) }
            VpnStateStore.write(this@MeshVpnService, VpnState.CONNECTED)
            updateNotification(preferences.cachedProfile)
            bearers.refresh()
        }
    }

    private suspend fun buildTun(): ParcelFileDescriptor? {
        val builder = Builder()
            .addAddress(TUN_ADDRESS, TUN_PREFIX_LEN)
            .addAddress(TUN_ADDRESS_V6, TUN_PREFIX_LEN_V6)
            .addRoute(ROUTE_ALL, ROUTE_ALL_PREFIX)
            .addRoute(ROUTE_ALL_V6, ROUTE_ALL_PREFIX)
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
        return withContext(Dispatchers.IO) { builder.establish() }
    }

    private suspend fun runPumps(pfd: ParcelFileDescriptor, liveEngine: MeshTunnelEngine) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        liveEngine.tunWriter = TunWriter { pkt ->
            withContext(Dispatchers.IO) {
                output.write(pkt)
                output.flush()
            }
        }
        liveEngine.onFrameReady = { frame -> egressFrames.trySend(frame) }
        inboundHandler.bindEngine { frame -> liveEngine.ingestFromMesh(frame) }
        try {
            tunReader(input, liveEngine)
        } finally {
            inboundHandler.unbindEngine()
            liveEngine.onFrameReady = null
            liveEngine.tunWriter = null
            runCatching { input.close() }
            runCatching { output.close() }
        }
    }

    private suspend fun drainEgress() {
        for (frame in egressFrames) {
            val live = engine ?: continue
            if (live.routingProfile == RoutingProfile.MAX_PRIVACY) {
                SphinxEgress.wrapAndSend(
                    frame = frame,
                    sphinx = sphinx,
                    tracker = tracker,
                    pathSelector = pathSelector,
                    bearers = bearers,
                    keyManager = keyManager,
                    loopProbes = loopProbes,
                )
            } else {
                // Never send raw TUN IPv4 over bearers. Profiles that cannot
                // Sphinx-wrap drop the frame rather than leak plaintext.
                SecureLog.w(TAG, "dropping TUN frame: profile cannot Sphinx-wrap")
            }
        }
    }

    private suspend fun tunReader(input: FileInputStream, liveEngine: MeshTunnelEngine) {
        val buffer = ByteArray(READ_BUFFER_SIZE)
        withContext(Dispatchers.IO) {
            while (isActive) {
                val n = runCatching { input.read(buffer) }.getOrElse { -1 }
                when {
                    n < 0 -> break
                    n == 0 -> delay(NON_BLOCKING_IDLE_MS)
                    else -> {
                        val pkt = buffer.copyOf(n)
                        val dnsReply = MeshDnsStub.replyIfQuery(pkt, DNS_IPV4)
                        if (dnsReply != null) {
                            runCatching { liveEngine.tunWriter?.write(dnsReply) }
                            continue
                        }
                        runCatching { liveEngine.ingestFromTun(pkt) }
                            .onFailure { e -> SecureLog.e(TAG, "ingestFromTun error; dropping packet", e) }
                    }
                }
            }
        }
    }

    private fun tearDown(state: VpnState) {
        pumpJob?.cancel()
        pumpJob = null
        inboundHandler.unbindEngine()
        engine?.onFrameReady = null
        engine?.tunWriter = null
        engine = null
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
        private const val TUN_ADDRESS_V6 = "fd00:13:37::2"
        private const val TUN_PREFIX_LEN_V6 = 64
        private const val ROUTE_ALL = "0.0.0.0"
        private const val ROUTE_ALL_V6 = "::"
        private const val ROUTE_ALL_PREFIX = 0
        private const val DNS_ADDRESS = "10.13.37.1"
        private val DNS_IPV4 = byteArrayOf(10, 13, 37, 1)
        private const val MTU = 1500
        private const val SESSION_NAME = "Cairn"
        private const val READ_BUFFER_SIZE = 32767
        private const val NON_BLOCKING_IDLE_MS = 10L
        private const val EGRESS_CAPACITY = 64

        const val ACTION_START = "com.cairn.vpn.START"
        const val ACTION_STOP = "com.cairn.vpn.STOP"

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
