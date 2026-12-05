package com.privacymesh.desktop.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material.Button
import androidx.compose.material.Card
import androidx.compose.material.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import com.privacymesh.core.routing.AdvancedRoutingConfig
import com.privacymesh.core.routing.RouteProposal
import kotlinx.coroutines.delay

/**
 * Display-only live route approval dialog. Bearer, jurisdiction, compellability
 * only — no mesh IDs, keys, or IP addresses.
 */
@Composable
fun RouteApprovalDialog(
    proposal: RouteProposal,
    timeoutMs: Long = AdvancedRoutingConfig.DEFAULT_APPROVAL_TIMEOUT_MS,
    onSendNow: () -> Unit,
    onQueue: () -> Unit,
) {
    var remainingMs by remember(proposal.messageId) { mutableStateOf(timeoutMs) }
    LaunchedEffect(proposal.messageId, timeoutMs) {
        remainingMs = timeoutMs
        while (remainingMs > 0L) {
            delay(TICK_MS)
            remainingMs = (remainingMs - TICK_MS).coerceAtLeast(0L)
        }
        onQueue()
    }
    val overall = proposal.hops.maxOfOrNull { it.compellabilityScore } ?: 0.0
    Dialog(onDismissRequest = onQueue) {
        Column(Modifier.padding(16.dp)) {
            Text("Approve route")
            Text("Hops: ${proposal.hops.size}")
            Text("Remaining: ${remainingMs / MS_PER_SEC}s")
            Text("Path compellability: ${"%.2f".format(overall)}")
            proposal.hops.forEach { hop ->
                Card(Modifier.padding(4.dp)) {
                    Column(Modifier.padding(8.dp)) {
                        Text("Hop ${hop.hopIndex}: ${hop.bearerType.displayName}")
                        Text("Jurisdiction: ${hop.jurisdiction ?: "Unknown"}")
                        Text(
                            "Compellability ${"%.2f".format(hop.compellabilityScore)}",
                            color = compelColor(hop.compellabilityScore),
                        )
                    }
                }
            }
            Row {
                Button(onClick = onSendNow, modifier = Modifier.padding(4.dp)) { Text("Send Now") }
                Button(onClick = onQueue, modifier = Modifier.padding(4.dp)) { Text("Queue for Later") }
            }
        }
    }
}

private fun compelColor(score: Double): Color = when {
    score <= GREEN_MAX -> Color(0xFF2E7D32)
    score <= AMBER_MAX -> Color(0xFFEF6C00)
    else -> Color(0xFFC62828)
}

private const val TICK_MS = 1_000L
private const val MS_PER_SEC = 1_000L
private const val GREEN_MAX = 0.2
private const val AMBER_MAX = 0.5
