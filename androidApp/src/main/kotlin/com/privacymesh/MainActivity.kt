package com.privacymesh

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.privacymesh.core.network.MeshDaemon
import com.privacymesh.ui.screens.AdvancedConfigScreen
import com.privacymesh.ui.screens.ConversationScreen
import com.privacymesh.ui.screens.HomeScreen
import com.privacymesh.ui.screens.MessagesScreen
import com.privacymesh.ui.screens.ProfileSelectionScreen
import com.privacymesh.ui.screens.SettingsScreen
import com.privacymesh.ui.screens.SOSScreen
import com.privacymesh.ui.screens.VpnScreen
import com.privacymesh.ui.theme.PrivacyMeshTheme
import dagger.hilt.android.AndroidEntryPoint

/**
 * Single-activity host. Compose navigation only; no business logic.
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
                    PrivacyMeshNav()
                }
            }
        }
    }
}

private object Routes {
    const val HOME = "home"
    const val MESSAGES = "messages"
    const val CONVERSATION = "conversation/{id}"
    const val SETTINGS = "settings"
    const val ADVANCED = "advanced"
    const val PROFILES = "profiles"
    const val SOS = "sos"
    const val VPN = "vpn"
}

@Composable
private fun PrivacyMeshNav() {
    val nav = rememberNavController()
    NavHost(navController = nav, startDestination = Routes.HOME) {
        composable(Routes.HOME) {
            HomeScreen(
                onOpenMessages = { nav.navigate(Routes.MESSAGES) },
                onOpenConversation = { id -> nav.navigate("conversation/$id") },
                onOpenSettings = { nav.navigate(Routes.SETTINGS) },
                onOpenProfiles = { nav.navigate(Routes.PROFILES) },
                onOpenSos = { nav.navigate(Routes.SOS) },
                onOpenVpn = { nav.navigate(Routes.VPN) },
            )
        }
        composable(Routes.MESSAGES) {
            MessagesScreen(
                onOpenConversation = { id -> nav.navigate("conversation/$id") },
                onBack = { nav.popBackStack() },
            )
        }
        composable(
            Routes.CONVERSATION,
            arguments = listOf(navArgument("id") { type = NavType.LongType }),
        ) { entry ->
            val id = entry.arguments?.getLong("id") ?: 0L
            ConversationScreen(
                conversationId = id,
                onBack = { nav.popBackStack() },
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
        composable(Routes.VPN) {
            VpnScreen(onBack = { nav.popBackStack() })
        }
    }
}
