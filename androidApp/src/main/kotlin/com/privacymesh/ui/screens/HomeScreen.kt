package com.privacymesh.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.VpnKey
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import com.privacymesh.ui.components.ConnectionStatusBar
import com.privacymesh.ui.components.ProfileBadge
import com.privacymesh.ui.components.SOSButton
import com.privacymesh.viewmodel.HomeViewModel

/** Home: connection, profile, recent conversations, SOS shortcut. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    onOpenMessages: () -> Unit,
    onOpenConversation: (Long) -> Unit,
    onOpenSettings: () -> Unit,
    onOpenProfiles: () -> Unit,
    onOpenSos: () -> Unit,
    onOpenVpn: () -> Unit,
    vm: HomeViewModel = hiltViewModel(),
) {
    val profile by vm.profile.collectAsStateWithLifecycle()
    val connection by vm.connection.collectAsStateWithLifecycle()
    val conversations by vm.conversationsFlow.collectAsStateWithLifecycle()
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.home_title)) },
                actions = {
                    IconButton(onClick = onOpenVpn) {
                        Icon(Icons.Outlined.VpnKey, contentDescription = stringResource(R.string.vpn_title))
                    }
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Outlined.Settings, contentDescription = stringResource(R.string.settings_title))
                    }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            ConnectionStatusBar(connection)
            Row(
                Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onOpenProfiles)
                    .padding(horizontal = 16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(stringResource(R.string.settings_routing_profile), style = MaterialTheme.typography.titleMedium)
                ProfileBadge(profile)
            }
            Spacer(Modifier.height(8.dp))
            Text(
                stringResource(R.string.home_recent),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.padding(horizontal = 16.dp),
            )
            if (conversations.isEmpty()) {
                Text(
                    stringResource(R.string.home_empty),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(16.dp),
                )
            } else {
                LazyColumn(Modifier.weight(1f)) {
                    items(conversations, key = { it.id }) { c ->
                        Text(
                            text = c.displayName,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onOpenConversation(c.id) }
                                .padding(16.dp),
                            style = MaterialTheme.typography.bodyLarge,
                        )
                    }
                }
            }
            Spacer(Modifier.weight(1f, fill = conversations.isEmpty()))
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                SOSButton(
                    onPressStart = {},
                    onPressEnd = {},
                    onActivate = onOpenSos,
                )
                Text(
                    stringResource(R.string.sos_hold_hint),
                    style = MaterialTheme.typography.labelLarge,
                    modifier = Modifier.clickable(onClick = onOpenMessages),
                )
            }
        }
    }
}
