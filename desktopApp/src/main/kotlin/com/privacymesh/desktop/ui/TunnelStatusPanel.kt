package com.privacymesh.desktop.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.Button
import androidx.compose.material.MaterialTheme
import androidx.compose.material.Switch
import androidx.compose.material.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.privacymesh.desktop.tun.DesktopTunnelConfig

/** Lifecycle of the desktop TUN / SOCKS5 tunnel. */
enum class TunnelStatus { STOPPED, STARTING, RUNNING, ERROR }

private val ColorRunning = Color(0xFF4CAF50)
private val ColorStarting = Color(0xFFFFC107)
private val ColorStopped = Color(0xFF9E9E9E)
private val ColorError = Color(0xFFF44336)

/**
 * Full-width status panel: indicator dot, label, address info, on/off toggle,
 * and a Settings button. Auto-starts on launch; users toggle here if needed.
 *
 * @param status current tunnel state
 * @param config addresses shown in the panel
 * @param onStart called when the toggle is turned on
 * @param onStop called when the toggle is turned off
 * @param onOpenSettings opens the settings screen (always shown)
 */
@Composable
fun TunnelStatusPanel(
    status: TunnelStatus,
    config: DesktopTunnelConfig,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onOpenSettings: (() -> Unit)? = null,
) {
    val indicatorColor = when (status) {
        TunnelStatus.STOPPED -> ColorStopped
        TunnelStatus.STARTING -> ColorStarting
        TunnelStatus.RUNNING -> ColorRunning
        TunnelStatus.ERROR -> ColorError
    }
    val isActive = status == TunnelStatus.RUNNING || status == TunnelStatus.STARTING

    Column(
        Modifier
            .fillMaxWidth()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Status indicator
        Box(
            Modifier
                .size(80.dp)
                .background(indicatorColor, CircleShape),
        )

        Spacer(Modifier.height(16.dp))

        Text(
            text = when (status) {
                TunnelStatus.RUNNING -> "Protected"
                TunnelStatus.STARTING -> "Connecting…"
                TunnelStatus.STOPPED -> "Disconnected"
                TunnelStatus.ERROR -> "Error"
            },
            style = MaterialTheme.typography.h6,
        )

        Spacer(Modifier.height(8.dp))

        Text(
            text = if (isActive) "Routing traffic via ${config.tunAddress}/${config.prefixLen}"
                   else "Traffic is using your normal connection",
            style = MaterialTheme.typography.body2,
            color = MaterialTheme.colors.onSurface.copy(alpha = 0.6f),
        )

        if (config.socks5Enabled) {
            Text(
                text = "SOCKS5 proxy  127.0.0.1:${config.socks5Port}",
                style = MaterialTheme.typography.caption,
                color = MaterialTheme.colors.onSurface.copy(alpha = 0.5f),
            )
        }

        Spacer(Modifier.height(24.dp))

        // Single toggle
        Switch(
            checked = isActive,
            onCheckedChange = { on -> if (on) onStart() else onStop() },
            enabled = status != TunnelStatus.STARTING,
        )

        Spacer(Modifier.height(16.dp))

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (onOpenSettings != null) {
                Button(onClick = onOpenSettings) { Text("Settings") }
            }
        }
    }
}
