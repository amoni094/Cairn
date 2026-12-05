package com.privacymesh.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.ui.theme.MeshDanger
import com.privacymesh.ui.theme.MeshOk
import com.privacymesh.ui.theme.MeshPrimary
import com.privacymesh.ui.theme.MeshWarn

/** Chip showing the active [RoutingProfile]. */
@Composable
fun ProfileBadge(profile: RoutingProfile, modifier: Modifier = Modifier) {
    val color = when (profile) {
        RoutingProfile.MAX_PRIVACY -> MeshPrimary
        RoutingProfile.BALANCED -> MeshOk
        RoutingProfile.INTERNET_DOWN_RELAY -> MeshWarn
        RoutingProfile.SOS -> MeshDanger
    }
    Text(
        text = profile.displayName.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onBackground,
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.25f))
            .padding(horizontal = 8.dp, vertical = 4.dp),
    )
}
