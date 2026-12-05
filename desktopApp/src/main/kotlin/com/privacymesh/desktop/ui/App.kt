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
import com.privacymesh.desktop.daemon.DesktopDaemon
import kotlinx.coroutines.launch
import org.koin.core.context.GlobalContext

/**
 * Compose Desktop window. Three screens: Home, Conversation, Settings.
 * SOS is omitted on desktop by product contract.
 */
@Composable
fun App(onClose: () -> Unit) {
    val koin = GlobalContext.get()
    val daemon = remember { koin.get<DesktopDaemon>() }
    val pathSelector = remember { koin.get<PathSelector>() }
    val scope = rememberCoroutineScope()
    var screen by remember { mutableStateOf<DesktopScreen>(DesktopScreen.Home) }
    var pendingProposal by remember { mutableStateOf<RouteProposal?>(null) }

    LaunchedEffect(Unit) {
        daemon.start()
    }
    LaunchedEffect(pathSelector) {
        pathSelector.routeProposalFlow.collect { pendingProposal = it }
    }
    DisposableEffect(Unit) {
        onDispose {
            scope.launch { daemon.stop() }
        }
    }

    Window(
        onCloseRequest = {
            scope.launch { daemon.stop() }
            onClose()
        },
        title = "Privacy Mesh",
    ) {
        MaterialTheme {
            when (val current = screen) {
                is DesktopScreen.Home -> HomeScreen(
                    onOpenConversation = { id -> screen = DesktopScreen.Conversation(id) },
                    onOpenSettings = { screen = DesktopScreen.Settings },
                )
                is DesktopScreen.Conversation -> ConversationScreen(
                    conversationId = current.conversationId,
                    onBack = { screen = DesktopScreen.Home },
                )
                is DesktopScreen.Settings -> SettingsScreen(
                    onBack = { screen = DesktopScreen.Home },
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
