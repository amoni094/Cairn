package com.cairn.desktop.ui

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
import com.cairn.core.crypto.KeyManager
import com.cairn.core.crypto.SphinxLayer
import com.cairn.core.messaging.SphinxEgress
import com.cairn.core.network.InboundPacketHandler
import com.cairn.core.network.MeshPreferences
import com.cairn.core.network.MixCapableTracker
import com.cairn.core.routing.PathSelector
import com.cairn.core.routing.LoopProbeTracker
import com.cairn.core.routing.RouteProposal
import com.cairn.core.routing.RoutingProfile
import com.cairn.core.util.AppResult
import com.cairn.desktop.daemon.DesktopDaemon
import com.cairn.desktop.tun.DesktopTunnelManager
import com.cairn.tunnel.MeshTunnelEngine
import com.cairn.tunnel.TunWriter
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
 * Cairn is a protocol layer, not a messaging application.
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
                    // Non-Sphinx profiles (BALANCED, INTERNET_DOWN) send MeshTunnelFrame unwrapped.
                    // This is intentional: anonymity is not a goal of these profiles (see SECURITY_DESIGN.md §6).
                    // MAX_PRIVACY always goes through SphinxEgress.wrapAndSend above.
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
        // RouteApprovalDialog is wired below; collect here to trigger recomposition.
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
        title = "Cairn",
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
