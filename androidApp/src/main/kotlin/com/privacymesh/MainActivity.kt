package com.privacymesh

import android.os.Bundle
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
import com.privacymesh.core.network.MeshDaemon
import com.privacymesh.core.routing.RouteProposal
import com.privacymesh.ui.screens.AdvancedConfigScreen
import com.privacymesh.ui.screens.ProfileSelectionScreen
import com.privacymesh.ui.screens.RouteApprovalScreen
import com.privacymesh.ui.screens.SettingsScreen
import com.privacymesh.ui.screens.SOSScreen
import com.privacymesh.ui.screens.VpnScreen
import com.privacymesh.ui.theme.PrivacyMeshTheme
import dagger.hilt.android.AndroidEntryPoint

/**
 * Single-activity host. VPN tunnel control is the primary screen.
 * Settings, profile selection, advanced routing config, and SOS are
 * reachable from there. Messaging UI has been removed — PrivacyMesh is
 * a protocol layer, not a messaging application.
 */
@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        MeshDaemon.start(this)
        enableEdgeToEdge()
        setContent {
            PrivacyMeshTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    PrivacyMeshRoot()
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
    const val SOS = "sos"
}

@Composable
private fun PrivacyMeshRoot() {
    // Route-approval overlay is shown above the nav stack when a proposal arrives.
    // In production this would collect from a shared ViewModel; null = no pending proposal.
    var pendingProposal by rememberSaveable { mutableStateOf<RouteProposal?>(null) }
    val nav = rememberNavController()

    NavHost(navController = nav, startDestination = Routes.VPN) {
        composable(Routes.VPN) {
            VpnScreen(
                onBack = null,
                onOpenSettings = { nav.navigate(Routes.SETTINGS) },
                onOpenSos = { nav.navigate(Routes.SOS) },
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
        composable(Routes.SOS) {
            SOSScreen(onBack = { nav.popBackStack() })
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
