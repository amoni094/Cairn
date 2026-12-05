package com.privacymesh.desktop.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.Button
import androidx.compose.material.Text
import androidx.compose.material.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.privacymesh.core.messaging.ConversationManager
import com.privacymesh.desktop.tun.DesktopTunnelConfig
import org.koin.core.context.GlobalContext

@Composable
fun HomeScreen(
    onOpenConversation: (Long) -> Unit,
    onOpenSettings: () -> Unit,
    tunnelStatus: TunnelStatus,
    tunnelConfig: DesktopTunnelConfig,
    onStartTunnel: () -> Unit,
    onStopTunnel: () -> Unit,
) {
    val conversations = remember { GlobalContext.get().get<ConversationManager>() }
    val list by conversations.observeAll().collectAsState(initial = emptyList())

    Column(Modifier.fillMaxSize()) {
        TopAppBar(title = { Text("Conversations") })
        TunnelStatusPanel(
            status = tunnelStatus,
            config = tunnelConfig,
            onStart = onStartTunnel,
            onStop = onStopTunnel,
        )
        Button(onClick = onOpenSettings, modifier = Modifier.padding(8.dp)) {
            Text("Settings")
        }
        LazyColumn {
            items(list, key = { it.id }) { conv ->
                Text(
                    text = conv.displayName,
                    modifier = Modifier
                        .clickable { onOpenConversation(conv.id) }
                        .padding(16.dp),
                )
            }
        }
    }
}
