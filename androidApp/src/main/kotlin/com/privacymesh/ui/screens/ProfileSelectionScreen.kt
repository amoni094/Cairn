package com.privacymesh.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.privacymesh.R
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.ui.components.ProfileBadge
import com.privacymesh.ui.theme.MeshSurfaceHigh
import com.privacymesh.viewmodel.SettingsViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileSelectionScreen(
    onBack: () -> Unit,
    vm: SettingsViewModel = hiltViewModel(),
) {
    val current by vm.profile.collectAsStateWithLifecycle()
    val cards = listOf(
        RoutingProfile.MAX_PRIVACY to stringResource(R.string.profile_max_privacy_summary),
        RoutingProfile.BALANCED to stringResource(R.string.profile_balanced_summary),
        RoutingProfile.INTERNET_DOWN_RELAY to stringResource(R.string.profile_internet_down_summary),
        RoutingProfile.SOS to stringResource(R.string.profile_sos_summary),
    )
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.settings_routing_profile)) },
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
            cards.forEach { (profile, summary) ->
                val selectable = profile != RoutingProfile.SOS
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp)
                        .then(
                            if (selectable) Modifier.clickable { vm.setProfile(profile); onBack() }
                            else Modifier,
                        ),
                    colors = CardDefaults.cardColors(
                        containerColor = if (profile == current) {
                            MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)
                        } else {
                            MeshSurfaceHigh
                        },
                    ),
                ) {
                    Column(Modifier.padding(16.dp)) {
                        ProfileBadge(profile)
                        Text(
                            summary,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(top = 8.dp),
                        )
                        Text(
                            profile.securitySummary,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(top = 8.dp),
                        )
                    }
                }
            }
        }
    }
}
