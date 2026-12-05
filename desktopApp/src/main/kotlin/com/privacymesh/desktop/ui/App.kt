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
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.RouteProposal
import com.privacymesh.core.util.AppResult
import com.privacymesh.desktop.daemon.DesktopDaemon
import com.privacymesh.desktop.tun.DesktopTunnelManager
import com.privacymesh.tunnel.MeshTunnelEngine
import com.privacymesh.tunnel.TunWriter
import kotlinx.coroutines.launch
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
    val scope = rememberCoroutineScope()
    var screen by remember { mutableStateOf<DesktopScreen>(DesktopScreen.Tunnel) }
    var pendingProposal by remember { mutableStateOf<RouteProposal?>(null) }
    var tunnelStatus by remember { mutableStateOf(TunnelStatus.STOPPED) }

    LaunchedEffect(Unit) {
        val meshEngine = koin.get<MeshTunnelEngine>()
        tunnelManager.onTunPacket = { raw -> meshEngine.ingestFromTun(raw) }
        meshEngine.tunWriter = TunWriter { pkt -> tunnelManager.writeMeshPacket(pkt) }
        meshEngine.onFrameReady = { frame ->
            scope.launch {
                daemon.bearers.sendOnAll(ByteArray(16), frame)
            }
        }
        tunnelStatus = TunnelStatus.STARTING
        tunnelStatus = when (tunnelManager.start()) {
            is AppResult.Success -> TunnelStatus.RUNNING
            is AppResult.Failure -> TunnelStatus.ERROR
        }
    }
    LaunchedEffect(pathSelector) {
        pathSelector.routeProposalFlow.collect { pendingProposal = it }
    }
    DisposableEffect(Unit) {
        onDispose {
            tunnelManager.onTunPacket = null
            koin.get<MeshTunnelEngine>().tunWriter = null
            koin.get<MeshTunnelEngine>().onFrameReady = null
            scope.launch { tunnelManager.stop() }
        }
    }

    Window(
        onCloseRequest = {
            scope.launch { tunnelManager.stop() }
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
