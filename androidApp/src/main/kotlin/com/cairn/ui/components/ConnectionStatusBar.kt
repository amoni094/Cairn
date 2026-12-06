package com.cairn.ui.components

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.cairn.R
import com.cairn.core.network.ConnectionState
import com.cairn.ui.theme.MeshMuted
import com.cairn.ui.theme.MeshOk
import com.cairn.ui.theme.MeshWarn

/** Single-line bearer/connection status. */
@Composable
fun ConnectionStatusBar(state: ConnectionState, modifier: Modifier = Modifier) {
    val (label, color) = when (state) {
        ConnectionState.SEARCHING -> stringResource(R.string.conn_searching) to MeshWarn
        ConnectionState.CONNECTED -> stringResource(R.string.conn_connected) to MeshOk
        ConnectionState.OFFLINE -> stringResource(R.string.conn_offline) to MeshMuted
        ConnectionState.MESH_FALLBACK -> stringResource(R.string.conn_fallback) to MeshWarn
    }
    Text(
        text = label,
        style = MaterialTheme.typography.labelLarge,
        color = color,
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
    )
}
