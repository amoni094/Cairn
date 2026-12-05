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
import androidx.compose.material.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.privacymesh.desktop.tun.DesktopTunnelConfig

/**
 * Lifecycle of the desktop TUN / SOCKS5 tunnel.
 */
enum class TunnelStatus {
    STOPPED,
    STARTING,
    RUNNING,
    ERROR,
}

/**
 * Compact status strip: indicator, TUN address, optional SOCKS5 port, start/stop.
 *
 * @param status current tunnel state
 * @param config addresses shown in the panel
 * @param onStart start button
 * @param onStop stop button
 */
@Composable
fun TunnelStatusPanel(
    status: TunnelStatus,
    config: DesktopTunnelConfig,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onOpenSettings: (() -> Unit)? = null,
) {
    val indicator = when (status) {
        TunnelStatus.STOPPED -> Color.Gray
        TunnelStatus.STARTING -> Color(0xFFFFC107)
        TunnelStatus.RUNNING -> Color(0xFF4CAF50)
        TunnelStatus.ERROR -> Color(0xFFF44336)
    }
    Column(Modifier.fillMaxWidth().padding(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .size(12.dp)
                    .background(indicator, CircleShape),
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = status.name,
                style = MaterialTheme.typography.subtitle1,
            )
        }
        Spacer(Modifier.height(8.dp))
        Text("TUN ${config.tunName}  ${config.tunAddress}/${config.prefixLen}  mtu ${config.mtu}")
        if (config.socks5Enabled) {
            Text("SOCKS5  127.0.0.1:${config.socks5Port}")
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = onStart,
                enabled = status == TunnelStatus.STOPPED || status == TunnelStatus.ERROR,
            ) { Text("Start") }
            Button(
                onClick = onStop,
                enabled = status == TunnelStatus.RUNNING || status == TunnelStatus.STARTING,
            ) { Text("Stop") }
            if (onOpenSettings != null) {
                Button(onClick = onOpenSettings) { Text("Settings") }
            }
        }
    }
}
