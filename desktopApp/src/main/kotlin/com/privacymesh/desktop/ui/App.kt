package com.privacymesh.desktop.ui

import androidx.compose.material.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.window.Window
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.messaging.SphinxEgress
import com.privacymesh.core.network.InboundPacketHandler
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.LoopProbeTracker
import com.privacymesh.core.routing.RouteProposal
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import com.privacymesh.desktop.daemon.DesktopDaemon
import com.privacymesh.desktop.tun.DesktopTunnelManager
import com.privacymesh.tunnel.MeshTunnelEngine
import com.privacymesh.tunnel.TunWriter
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.koin.core.context.GlobalContext

/**
 * Compose Desktop application window.
 * The tunnel control screen is the primary view; settings and advanced
 * routing config are reachable from there. Messaging UI has been removed —
 * PrivacyMesh is a protocol layer, not a messaging application.
 */
@Composable
fun App(onClose: () -> Unit) {
    val koin = GlobalContext.get()
    val tunnelManager = remember { koin.get<DesktopTunnelManager>() }
    val pathSelector = remember { koin.get<PathSelector>() }
    val daemon = remember { koin.get<DesktopDaemon>() }
    val sphinx = remember { koin.get<SphinxLayer>() }
    val tracker = remember { koin.get<MixCapableTracker>() }
    val keyManager = remember { koin.get<KeyManager>() }
    val loopProbes = remember { koin.get<LoopProbeTracker>() }
    val preferences = remember { koin.get<MeshPreferences>() }
    val inboundHandler = remember { koin.get<InboundPacketHandler>() }
    val scope = rememberCoroutineScope()
    val egressFrames = remember { Channel<ByteArray>(EGRESS_CAPACITY, BufferOverflow.DROP_OLDEST) }
    var screen by remember { mutableStateOf<DesktopScreen>(DesktopScreen.Tunnel) }
    var pendingProposal by remember { mutableStateOf<RouteProposal?>(null) }
    var tunnelStatus by remember { mutableStateOf(TunnelStatus.STOPPED) }
    var meshEngine by remember { mutableStateOf<MeshTunnelEngine?>(null) }

    LaunchedEffect(Unit) {
        val engine = MeshTunnelEngine(
            scope = tunnelManager.scope,
            profile = preferences.profile(),
            bearerManager = daemon.bearers,
            pathSelector = pathSelector,
        )
        meshEngine = engine
        inboundHandler.bindEngine { frame -> engine.ingestFromMesh(frame) }
        tunnelManager.onTunPacket = { raw -> engine.ingestFromTun(raw) }
        engine.tunWriter = TunWriter { pkt -> tunnelManager.writeMeshPacket(pkt) }
        engine.onFrameReady = { frame -> egressFrames.trySend(frame) }
        launch {
            for (frame in egressFrames) {
                if (engine.routingProfile == RoutingProfile.MAX_PRIVACY) {
                    SphinxEgress.wrapAndSend(
                        frame = frame,
                        sphinx = sphinx,
                        tracker = tracker,
                        pathSelector = pathSelector,
                        bearers = daemon.bearers,
                        keyManager = keyManager,
                        loopProbes = loopProbes,
                    )
                } else {
                    daemon.bearers.sendOnAll(ByteArray(SphinxLayer.DEST_LEN), frame)
                }
            }
        }
        tunnelStatus = TunnelStatus.STARTING
        tunnelStatus = when (tunnelManager.start()) {
            is AppResult.Success -> TunnelStatus.RUNNING
            is AppResult.Failure -> TunnelStatus.ERROR
        }
    }
    LaunchedEffect(pathSelector) {
        // TODO: wire a real approval UI when requireRouteApproval=true
        // RouteApprovalDialog below is that UI; do not auto-complete(true) here.
        pathSelector.routeProposalFlow.collect { pendingProposal = it }
    }
    DisposableEffect(Unit) {
        onDispose {
            tunnelManager.onTunPacket = null
            inboundHandler.unbindEngine()
            meshEngine?.tunWriter = null
            meshEngine?.onFrameReady = null
            runBlocking {
                withContext(NonCancellable) {
                    tunnelManager.stop()
                }
            }
        }
    }

    Window(
        onCloseRequest = {
            runBlocking {
                withContext(NonCancellable) {
                    tunnelManager.stop()
                }
            }
            onClose()
        },
        title = "PrivacyMesh",
    ) {
        MaterialTheme {
            when (screen) {
                is DesktopScreen.Tunnel -> TunnelStatusPanel(
                    status = tunnelStatus,
                    config = tunnelManager.config,
                    onStart = {
                        scope.launch {
                            tunnelStatus = TunnelStatus.STARTING
                            tunnelStatus = when (tunnelManager.start()) {
                                is AppResult.Success -> TunnelStatus.RUNNING
                                is AppResult.Failure -> TunnelStatus.ERROR
                            }
                        }
                    },
                    onStop = {
                        scope.launch {
                            tunnelManager.stop()
                            tunnelStatus = TunnelStatus.STOPPED
                        }
                    },
                    onOpenSettings = { screen = DesktopScreen.Settings },
                )
                is DesktopScreen.Settings -> SettingsScreen(
                    onBack = { screen = DesktopScreen.Tunnel },
                    onOpenAdvanced = { screen = DesktopScreen.AdvancedConfig },
                )
                is DesktopScreen.AdvancedConfig -> AdvancedConfigScreen(
                    onBack = { screen = DesktopScreen.Settings },
                )
            }
            pendingProposal?.let { proposal ->
                RouteApprovalDialog(
                    proposal = proposal,
                    onSendNow = {
                        proposal.approval.complete(true)
                        pendingProposal = null
                    },
                    onQueue = {
                        proposal.approval.complete(false)
                        pendingProposal = null
                    },
                )
            }
        }
    }
}

private const val EGRESS_CAPACITY = 64
