package com.privacymesh.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.privacymesh.R
import com.privacymesh.ui.components.ProfileBadge
import com.privacymesh.viewmodel.SettingsViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    onOpenProfiles: () -> Unit,
    onOpenAdvanced: () -> Unit,
    onBack: () -> Unit,
    vm: SettingsViewModel = hiltViewModel(),
) {
    val profile by vm.profile.collectAsStateWithLifecycle()
    val meshRelay by vm.meshRelay.collectAsStateWithLifecycle()
    val torRelay by vm.torRelay.collectAsStateWithLifecycle()
    val torBridge by vm.torBridge.collectAsStateWithLifecycle()
    val mailbox by vm.mailbox.collectAsStateWithLifecycle()
    val internetRelay by vm.internetRelay.collectAsStateWithLifecycle()
    var confirmRotate by remember { mutableStateOf(false) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.settings_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = null)
                    }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState()),
        ) {
            ListItem(
                headlineContent = { Text(stringResource(R.string.settings_routing_profile)) },
                supportingContent = { ProfileBadge(profile) },
                trailingContent = {
                    TextButton(onClick = onOpenProfiles) { Text("Change") }
                },
            )
            ListItem(
                headlineContent = { Text("Advanced Config") },
                supportingContent = {
                    Text("Per-hop bearers, exclusions, routing tables, live route approval")
                },
                trailingContent = {
                    TextButton(onClick = onOpenAdvanced) { Text("Open") }
                },
            )
            HorizontalDivider()
            Text(
                stringResource(R.string.settings_contributions),
                modifier = Modifier.padding(16.dp),
            )
            Text(
                stringResource(R.string.settings_contributions_off),
                modifier = Modifier.padding(horizontal = 16.dp),
            )
            ToggleRow(stringResource(R.string.settings_mesh_relay), meshRelay, vm::setMeshRelay)
            ToggleRow(stringResource(R.string.settings_tor_relay), torRelay, vm::setTorRelay)
            ToggleRow(stringResource(R.string.settings_tor_bridge), torBridge, vm::setTorBridge)
            ToggleRow(stringResource(R.string.settings_mailbox), mailbox, vm::setMailbox)
            ToggleRow(stringResource(R.string.settings_internet_relay), internetRelay, vm::setInternetRelay)
            HorizontalDivider()
            ListItem(
                headlineContent = { Text(stringResource(R.string.settings_rotate_identity)) },
                supportingContent = { Text(stringResource(R.string.settings_rotate_identity_hint)) },
                trailingContent = {
                    TextButton(onClick = { confirmRotate = true }) {
                        Text(stringResource(R.string.settings_rotate_identity))
                    }
                },
            )
        }
    }
    if (confirmRotate) {
        AlertDialog(
            onDismissRequest = { confirmRotate = false },
            title = { Text(stringResource(R.string.settings_rotate_identity)) },
            text = { Text(stringResource(R.string.settings_rotate_identity_confirm)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmRotate = false
                        vm.rotateIdentity()
                    },
                ) { Text(stringResource(R.string.settings_rotate_identity_continue)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmRotate = false }) {
                    Text(stringResource(R.string.settings_rotate_identity_cancel))
                }
            },
        )
    }
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    ListItem(
        headlineContent = { Text(label) },
        trailingContent = { Switch(checked = checked, onCheckedChange = onChange) },
    )
}
