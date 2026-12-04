package com.privacymesh.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.privacymesh.R
import com.privacymesh.core.network.ConnectionState
import com.privacymesh.ui.theme.MeshMuted
import com.privacymesh.ui.theme.MeshOk
import com.privacymesh.ui.theme.MeshWarn

@Composable
fun ConnectionStatusBar(state: ConnectionState, modifier: Modifier = Modifier) {
    val (label, color) = when (state) {
        ConnectionState.SEARCHING -> stringResource(R.string.conn_searching) to MeshWarn
        ConnectionState.CONNECTED -> stringResource(R.string.conn_connected) to MeshOk
        ConnectionState.OFFLINE -> stringResource(R.string.conn_offline) to MeshMuted
        ConnectionState.MESH_FALLBACK -> stringResource(R.string.conn_fallback) to MeshWarn
    }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(text = label, style = MaterialTheme.typography.labelLarge, color = color)
    }
}
