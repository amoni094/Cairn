package com.privacymesh.desktop.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material.Button
import androidx.compose.material.Text
import androidx.compose.material.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.routing.RoutingProfile
import kotlinx.coroutines.launch
import org.koin.core.context.GlobalContext

@Composable
fun SettingsScreen(onBack: () -> Unit, onOpenAdvanced: () -> Unit) {
    val prefs = remember { GlobalContext.get().get<MeshPreferences>() }
    val profile by prefs.profileFlow.collectAsState(initial = RoutingProfile.MAX_PRIVACY)
    val meshRelay by prefs.meshRelay.collectAsState(initial = false)
    val torRelay by prefs.torRelay.collectAsState(initial = false)
    val torBridge by prefs.torBridge.collectAsState(initial = false)
    val mailbox by prefs.mailbox.collectAsState(initial = false)
    val internetRelay by prefs.internetRelay.collectAsState(initial = false)
    val scope = rememberCoroutineScope()

    Column {
        TopAppBar(title = { Text("Settings") })
        Button(onClick = onBack, modifier = Modifier.padding(8.dp)) { Text("Back") }
        Text("Profile: ${profile.name}", modifier = Modifier.padding(8.dp))
        RoutingProfile.entries.filter { it != RoutingProfile.SOS }.forEach { p ->
            Button(
                onClick = { scope.launch { prefs.setProfile(p) } },
                modifier = Modifier.padding(4.dp),
            ) { Text(p.name) }
        }
        FlagRow("Mesh relay", meshRelay) {
            scope.launch { prefs.setFlag(MeshPreferences.KEY_MESH_RELAY, it) }
        }
        FlagRow("Tor relay", torRelay) {
            scope.launch { prefs.setFlag(MeshPreferences.KEY_TOR_RELAY, it) }
        }
        FlagRow("Tor bridge", torBridge) {
            scope.launch { prefs.setFlag(MeshPreferences.KEY_TOR_BRIDGE, it) }
        }
        FlagRow("Mailbox", mailbox) {
            scope.launch { prefs.setFlag(MeshPreferences.KEY_MAILBOX, it) }
        }
        FlagRow("Internet relay", internetRelay) {
            scope.launch { prefs.setFlag(MeshPreferences.KEY_INTERNET_RELAY, it) }
        }
        Button(
            onClick = onOpenAdvanced,
            modifier = Modifier.padding(8.dp),
        ) { Text("Advanced Config") }
    }
}
