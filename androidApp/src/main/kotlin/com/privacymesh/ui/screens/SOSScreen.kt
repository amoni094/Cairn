package com.privacymesh.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.privacymesh.R
import com.privacymesh.core.sos.SosManager
import com.privacymesh.ui.theme.MeshDanger
import com.privacymesh.viewmodel.SosViewModel

@Composable
fun SOSScreen(
    onBack: () -> Unit,
    vm: SosViewModel = hiltViewModel(),
) {
    val state by vm.state.collectAsStateWithLifecycle()
    Column(
        Modifier
            .fillMaxSize()
            .background(MeshDanger)
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Top,
    ) {
        Text(stringResource(R.string.sos_title), color = Color.White)
        Spacer(Modifier.height(12.dp))
        Text(stringResource(R.string.sos_warning_body), color = Color.White)
        Spacer(Modifier.height(16.dp))
        if (state.active) {
            Text(
                stringResource(R.string.sos_next_burst, state.nextBurstInSec),
                color = Color.White,
            )
            Button(
                onClick = {
                    vm.cancelActive()
                    onBack()
                },
                colors = ButtonDefaults.buttonColors(containerColor = Color.Black),
            ) {
                Text(stringResource(R.string.sos_cancel_active))
            }
        } else {
            Button(
                onClick = {
                    // Physical hold time is not enforced here (physical hold needs
                    // pointerInput in a future phase). The confirmation dialog below
                    // is the safety gate: user must explicitly confirm before SOS fires.
                    vm.beginHold()
                    vm.updateHold(SosManager.HOLD_MS)
                },
                colors = ButtonDefaults.buttonColors(containerColor = Color.Black),
            ) {
                Text(stringResource(R.string.sos_hold_hint))
            }
            TextButton(onClick = onBack) { Text(stringResource(R.string.sos_cancel), color = Color.White) }
        }
        Spacer(Modifier.height(16.dp))
        Text(stringResource(R.string.sos_log_title), color = Color.White)
        LazyColumn(Modifier.fillMaxWidth().weight(1f, fill = false)) {
            items(state.log) { entry ->
                Text(
                    "${entry.channel.name}: ${entry.note}",
                    color = Color.White,
                    modifier = Modifier.padding(vertical = 4.dp),
                )
            }
        }
    }
    if (state.awaitingConfirm && !state.active) {
        AlertDialog(
            onDismissRequest = vm::cancelHold,
            title = { Text(stringResource(R.string.sos_warning_title)) },
            text = { Text(SosManager.WARNING) },
            confirmButton = {
                Button(
                    onClick = vm::confirm,
                    colors = ButtonDefaults.buttonColors(containerColor = MeshDanger),
                ) { Text(stringResource(R.string.sos_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = vm::cancelHold) { Text(stringResource(R.string.sos_cancel)) }
            },
        )
    }
}
