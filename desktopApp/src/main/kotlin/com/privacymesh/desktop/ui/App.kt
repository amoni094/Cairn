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
import com.privacymesh.core.network.BearerManager
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.LoopProbeTracker
import com.privacymesh.core.routing.RouteProposal
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.privacymesh.core.util.wipe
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
    val sphinx = remember { koin.get<SphinxLayer>() }
    val tracker = remember { koin.get<MixCapableTracker>() }
    val keyManager = remember { koin.get<KeyManager>() }
    val loopProbes = remember { koin.get<LoopProbeTracker>() }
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
                if (meshEngine.routingProfile == RoutingProfile.MAX_PRIVACY) {
                    sphinxWrapAndSend(frame, sphinx, tracker, pathSelector, daemon.bearers, keyManager, loopProbes)
                } else {
                    // BALANCED / INTERNET_DOWN_RELAY: best-effort direct send, no Sphinx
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

private const val TAG = "DesktopApp"

private suspend fun sphinxWrapAndSend(
    frame: ByteArray,
    sphinx: SphinxLayer,
    tracker: MixCapableTracker,
    pathSelector: PathSelector,
    bearers: BearerManager,
    keyManager: KeyManager,
    loopProbes: LoopProbeTracker,
) {
    val peers = tracker.mixSet()
    if (peers.isEmpty()) {
        SecureLog.w(TAG, "MAX_PRIVACY: no mix peers; dropping frame")
        return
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
        return
    }
    val selectedHops = (path as AppResult.Success).value.hops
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
