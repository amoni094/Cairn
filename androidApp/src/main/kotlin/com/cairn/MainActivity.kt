package com.cairn

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.cairn.core.network.MeshDaemon
import com.cairn.core.routing.RouteProposal
import com.cairn.ui.screens.AdvancedConfigScreen
import com.cairn.ui.screens.ProfileSelectionScreen
import com.cairn.ui.screens.RouteApprovalScreen
import com.cairn.ui.screens.SettingsScreen

import com.cairn.ui.screens.VpnScreen
import com.cairn.ui.theme.CairnTheme
import dagger.hilt.android.AndroidEntryPoint

/**
 * Single-activity host. VPN tunnel control is the primary screen.
 * Settings, profile selection, and advanced routing config are
 * reachable from there. Messaging UI has been removed — Cairn is
 * a protocol layer, not a messaging application.
 */
@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        MeshDaemon.start(this)
        enableEdgeToEdge()
        setContent {
            CairnTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    CairnRoot()
                }
            }
        }
    }
}

private object Routes {
    const val VPN = "vpn"
    const val SETTINGS = "settings"
    const val ADVANCED = "advanced"
    const val PROFILES = "profiles"
}

@Composable
private fun CairnRoot() {
    // Route-approval overlay is shown above the nav stack when a proposal arrives.
    // In production this would collect from a shared ViewModel; null = no pending proposal.
    var pendingProposal by rememberSaveable { mutableStateOf<RouteProposal?>(null) }
    val nav = rememberNavController()

    NavHost(navController = nav, startDestination = Routes.VPN) {
        composable(Routes.VPN) {
            VpnScreen(
                onBack = null,
                onOpenSettings = { nav.navigate(Routes.SETTINGS) },
            )
        }
        composable(Routes.SETTINGS) {
            SettingsScreen(
                onOpenProfiles = { nav.navigate(Routes.PROFILES) },
                onOpenAdvanced = { nav.navigate(Routes.ADVANCED) },
                onBack = { nav.popBackStack() },
            )
        }
        composable(Routes.ADVANCED) {
            AdvancedConfigScreen(onBack = { nav.popBackStack() })
        }
        composable(Routes.PROFILES) {
            ProfileSelectionScreen(onBack = { nav.popBackStack() })
        }
    }

    pendingProposal?.let { proposal ->
        RouteApprovalScreen(
            proposal = proposal,
            onSendNow = { pendingProposal = null },
            onQueue = { pendingProposal = null },
        )
    }
}
