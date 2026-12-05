package com.privacymesh.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.privacymesh.R
import com.privacymesh.vpn.VpnState
import com.privacymesh.vpn.VpnViewModel

private val ColorConnected = Color(0xFF4CAF50)
private val ColorConnecting = Color(0xFFFFC107)
private val ColorDisconnected = Color(0xFF9E9E9E)
private val ColorError = Color(0xFFF44336)

/**
 * Primary screen. Shows connection status and a single toggle.
 * Everything else is in Settings. Routing starts automatically on first launch;
 * users can disable it here and re-enable with one tap.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VpnScreen(
    onBack: (() -> Unit)?,
    onOpenSettings: (() -> Unit)? = null,
    onOpenSos: (() -> Unit)? = null,
    vpnViewModel: VpnViewModel = hiltViewModel(),
) {
    val vpnState by vpnViewModel.vpnState.collectAsStateWithLifecycle()
    val profileName by vpnViewModel.profileName.collectAsStateWithLifecycle()

    val isActive = vpnState == VpnState.CONNECTED || vpnState == VpnState.CONNECTING

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("PrivacyMesh") },
                navigationIcon = {
                    if (onBack != null) {
                        IconButton(onClick = onBack) {
                            Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = null)
                        }
                    }
                },
                actions = {
                    if (onOpenSos != null) {
                        IconButton(onClick = onOpenSos) {
                            Icon(Icons.Outlined.Warning, contentDescription = stringResource(R.string.sos_title))
                        }
                    }
                    if (onOpenSettings != null) {
                        IconButton(onClick = onOpenSettings) {
                            Icon(Icons.Outlined.Settings, contentDescription = stringResource(R.string.settings_title))
                        }
                    }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(32.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // Large status indicator
            Box(
                Modifier
                    .size(120.dp)
                    .background(indicatorColor(vpnState), CircleShape),
            )

            Spacer(Modifier.height(28.dp))

            Text(
                text = stateLabel(vpnState),
                style = MaterialTheme.typography.headlineSmall,
                textAlign = TextAlign.Center,
            )

            Spacer(Modifier.height(6.dp))

            Text(
                text = profileName,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )

            Spacer(Modifier.height(32.dp))

            // Single on/off toggle — the entire UX
            Switch(
                checked = isActive,
                onCheckedChange = { on ->
                    if (on) vpnViewModel.requestConnect() else vpnViewModel.disconnect()
                },
                enabled = vpnState != VpnState.CONNECTING,
            )

            Spacer(Modifier.height(12.dp))

            Text(
                text = if (isActive) "Routing all traffic through the mesh"
                       else "Traffic is using your normal connection",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
private fun indicatorColor(state: VpnState): Color = when (state) {
    VpnState.CONNECTED -> ColorConnected
    VpnState.CONNECTING -> ColorConnecting
    VpnState.DISCONNECTED -> ColorDisconnected
    VpnState.PERMISSION_REQUIRED -> ColorError
}

@Composable
private fun stateLabel(state: VpnState): String = when (state) {
    VpnState.DISCONNECTED -> stringResource(R.string.vpn_state_disconnected)
    VpnState.CONNECTING -> stringResource(R.string.vpn_state_connecting)
    VpnState.CONNECTED -> stringResource(R.string.vpn_state_connected)
    VpnState.PERMISSION_REQUIRED -> stringResource(R.string.vpn_state_permission)
}
