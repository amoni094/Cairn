package com.privacymesh.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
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
 * Display-only live route approval. Shows bearer, jurisdiction, and
 * compellability — never mesh IDs, relay keys, or IP addresses.
 */
@Composable
fun RouteApprovalScreen(
    proposal: RouteProposal,
    timeoutMs: Long = AdvancedRoutingConfig.DEFAULT_APPROVAL_TIMEOUT_MS,
    onSendNow: () -> Unit,
    onQueue: () -> Unit,
) {
    var remainingMs by remember(proposal.messageId) { mutableLongStateOf(timeoutMs) }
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
        Card(Modifier.fillMaxWidth().padding(16.dp)) {
            Column(
                Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Approve route", style = MaterialTheme.typography.titleLarge)
                Text("Hops: ${proposal.hops.size}")
                Text("Remaining: ${remainingMs / MS_PER_SEC}s")
                Text("Path compellability: ${"%.2f".format(overall)}")
                proposal.hops.forEach { hop ->
                    Card(Modifier.fillMaxWidth()) {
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
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(onClick = onSendNow, modifier = Modifier.weight(1f)) { Text("Send Now") }
                    OutlinedButton(onClick = onQueue, modifier = Modifier.weight(1f)) {
                        Text("Queue for Later")
                    }
                }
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
