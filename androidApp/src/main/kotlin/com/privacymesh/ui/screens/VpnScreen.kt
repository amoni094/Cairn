package com.privacymesh.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.privacymesh.R
import com.privacymesh.vpn.VpnState
import com.privacymesh.vpn.VpnViewModel

/**
 * Connect/disconnect control for the device-wide PrivacyMesh VPN.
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
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.vpn_title)) },
                navigationIcon = {
                    if (onBack != null) {
                        IconButton(onClick = onBack) {
                            Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = null)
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
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = stringResource(R.string.vpn_profile_label, profileName),
                style = MaterialTheme.typography.titleMedium,
            )
            Spacer(Modifier.height(12.dp))
            Text(
                text = stateLabel(vpnState),
                style = MaterialTheme.typography.headlineSmall,
            )
            Spacer(Modifier.height(24.dp))
            when (vpnState) {
                VpnState.CONNECTED -> {
                    OutlinedButton(
                        onClick = vpnViewModel::disconnect,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(stringResource(R.string.vpn_disconnect))
                    }
                }
                VpnState.CONNECTING -> {
                    Button(
                        onClick = {},
                        enabled = false,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(stringResource(R.string.vpn_state_connecting))
                    }
                }
                VpnState.DISCONNECTED, VpnState.PERMISSION_REQUIRED -> {
                    Button(
                        onClick = vpnViewModel::requestConnect,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (vpnState == VpnState.PERMISSION_REQUIRED) {
                                stringResource(R.string.vpn_grant_permission)
                            } else {
                                stringResource(R.string.vpn_connect)
                            },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun stateLabel(state: VpnState): String = when (state) {
    VpnState.DISCONNECTED -> stringResource(R.string.vpn_state_disconnected)
    VpnState.CONNECTING -> stringResource(R.string.vpn_state_connecting)
    VpnState.CONNECTED -> stringResource(R.string.vpn_state_connected)
    VpnState.PERMISSION_REQUIRED -> stringResource(R.string.vpn_state_permission)
}
