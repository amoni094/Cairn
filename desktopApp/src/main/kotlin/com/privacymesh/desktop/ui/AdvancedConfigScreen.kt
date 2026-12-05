package com.privacymesh.desktop.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.Button
import androidx.compose.material.Slider
import androidx.compose.material.Switch
import androidx.compose.material.Text
import androidx.compose.material.TextField
import androidx.compose.material.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.routing.AdvancedRoutingConfig
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.routing.HopCipherSuite
import com.privacymesh.core.routing.HopConstraint
import com.privacymesh.core.routing.RoutingTable
import kotlinx.coroutines.launch
import org.koin.core.context.GlobalContext

/**
 * Desktop advanced routing configuration. Same constraints as Android; uses Dialog
 * for table editing (no bottom sheets).
 */
@Composable
fun AdvancedConfigScreen(onBack: () -> Unit) {
    val prefs = remember { GlobalContext.get().get<MeshPreferences>() }
    var config by remember { mutableStateOf(AdvancedRoutingConfig.DEFAULT) }
    val scope = rememberCoroutineScope()
    var editor by remember { mutableStateOf<RoutingTable?>(null) }
    var showNew by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        config = prefs.advancedRoutingConfig()
    }

    fun persist(next: AdvancedRoutingConfig) {
        config = next
        scope.launch { prefs.setAdvancedRoutingConfig(next) }
    }

    Column(Modifier.verticalScroll(rememberScrollState()).padding(8.dp)) {
        TopAppBar(title = { Text("Advanced Config") })
        Button(onClick = onBack, modifier = Modifier.padding(8.dp)) { Text("Back") }
        Text("AU jurisdiction is always excluded on every hop and cannot be disabled.")
        Text("Global bearer exclusions (selected = excluded)")
        BearerToggleRow(config.globalExcludedBearers) {
            persist(config.copy(globalExcludedBearers = it))
        }
        Text("Entry hop bearer forcing (empty = none)")
        BearerToggleRow(config.globalForcedEntryBearers) {
            persist(config.copy(globalForcedEntryBearers = it))
        }
        Text("Exit hop bearer forcing")
        BearerToggleRow(config.globalForcedExitBearers) {
            persist(config.copy(globalForcedExitBearers = it))
        }
        Row(Modifier.padding(8.dp)) {
            Text("Require approval before sending", modifier = Modifier.weight(1f))
            Switch(
                checked = config.requireRouteApproval,
                onCheckedChange = { persist(config.copy(requireRouteApproval = it)) },
            )
        }
        val timeoutSec = (config.approvalTimeoutMs / MS_PER_SEC).toFloat()
        Text("Approval timeout: ${timeoutSec.toInt()}s")
        Slider(
            value = timeoutSec,
            onValueChange = {
                persist(config.copy(approvalTimeoutMs = (it.toLong() * MS_PER_SEC)))
            },
            valueRange = MIN_TIMEOUT_SEC..MAX_TIMEOUT_SEC,
        )
        Text("Hop count: ${config.maxHops}")
        if (config.maxHops < AdvancedRoutingConfig.DEFAULT_HOPS) {
            Text("Warning: fewer than 3 hops weakens mix unlinkability.")
        }
        Slider(
            value = config.maxHops.toFloat(),
            onValueChange = { persist(config.copy(maxHops = it.toInt())) },
            valueRange = 1f..RoutingTable.MAX_HOPS.toFloat(),
        )
        Text("Per-destination routing tables")
        config.routingTables.forEach { table ->
            val hex = RoutingTable.meshIdToHex(table.destinationMeshId)
            Row(Modifier.padding(4.dp)) {
                Text("${hex.take(TRUNCATED_HEX_CHARS)}…  hops=${table.hopCount}", Modifier.weight(1f))
                Button(onClick = { editor = table }) { Text("Edit") }
                Button(
                    onClick = {
                        persist(
                            config.copy(
                                routingTables = config.routingTables.filterNot {
                                    it.destinationMeshId.contentEquals(table.destinationMeshId)
                                },
                            ),
                        )
                    },
                ) { Text("Delete") }
            }
        }
        Button(onClick = { showNew = true }) { Text("Add routing table") }
    }
    if (showNew || editor != null) {
        TableEditorDialog(
            initial = editor,
            onDismiss = {
                showNew = false
                editor = null
            },
            onSave = { entry ->
                val rest = config.routingTables.filterNot {
                    it.destinationMeshId.contentEquals(entry.destinationMeshId)
                }
                persist(config.copy(routingTables = rest + entry))
                showNew = false
                editor = null
            },
        )
    }
}

@Composable
private fun BearerToggleRow(selected: Set<BearerType>, onChange: (Set<BearerType>) -> Unit) {
    Column {
        BearerType.entries.forEach { bearer ->
            val on = bearer in selected
            Button(
                onClick = { onChange(if (on) selected - bearer else selected + bearer) },
                modifier = Modifier.padding(2.dp),
            ) { Text("${bearer.displayName}${if (on) " ✓" else ""}") }
        }
    }
}

@Composable
private fun TableEditorDialog(
    initial: RoutingTable?,
    onDismiss: () -> Unit,
    onSave: (RoutingTable) -> Unit,
) {
    var hex by remember {
        mutableStateOf(initial?.let { RoutingTable.meshIdToHex(it.destinationMeshId) } ?: "")
    }
    var hopCount by remember { mutableStateOf(initial?.hopCount ?: AdvancedRoutingConfig.DEFAULT_HOPS) }
    var constraints by remember {
        mutableStateOf(initial?.hopConstraints ?: List(hopCount) { i -> HopConstraint(i) })
    }
    Dialog(onDismissRequest = onDismiss) {
        Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState())) {
            Text("Routing table")
            TextField(
                value = hex,
                onValueChange = { hex = it },
                label = { Text("Destination mesh id (32 hex)") },
            )
            Text("Hops: $hopCount")
            Slider(
                value = hopCount.toFloat(),
                onValueChange = { v ->
                    hopCount = v.toInt()
                    constraints = List(hopCount) { i -> HopConstraint(i) }
                },
                valueRange = 1f..RoutingTable.MAX_HOPS.toFloat(),
            )
            constraints.forEachIndexed { index, hop ->
                Text("Hop $index")
                Text("Required bearers")
                BearerToggleRow(hop.requiredBearerTypes.orEmpty()) { next ->
                    constraints = constraints.toMutableList().also {
                        it[index] = hop.copy(requiredBearerTypes = next.ifEmpty { null })
                    }
                }
                Text("Excluded bearers")
                BearerToggleRow(hop.excludedBearerTypes.orEmpty()) { next ->
                    constraints = constraints.toMutableList().also {
                        it[index] = hop.copy(excludedBearerTypes = next.ifEmpty { null })
                    }
                }
                TextField(
                    value = hop.requiredJurisdictions?.joinToString(",") ?: "",
                    onValueChange = { text ->
                        val set = parseCsv(text)
                        constraints = constraints.toMutableList().also {
                            it[index] = hop.copy(requiredJurisdictions = set)
                        }
                    },
                    label = { Text("Required jurisdictions (AU ignored)") },
                )
                TextField(
                    value = hop.excludedJurisdictions?.joinToString(",") ?: "",
                    onValueChange = { text ->
                        val set = parseCsv(text)
                        constraints = constraints.toMutableList().also {
                            it[index] = hop.copy(excludedJurisdictions = set)
                        }
                    },
                    label = { Text("Excluded jurisdictions") },
                )
                Text("Cipher ${hop.cipherSuite ?: HopCipherSuite.DEFAULT}")
                HopCipherSuite.entries.forEach { suite ->
                    Button(
                        onClick = {
                            constraints = constraints.toMutableList().also {
                                it[index] = hop.copy(cipherSuite = suite)
                            }
                        },
                    ) { Text(suite.name) }
                }
            }
            Row {
                Button(
                    onClick = {
                        val id = RoutingTable.meshIdFromHex(hex) ?: return@Button
                        onSave(RoutingTable(id, constraints, hopCount))
                    },
                ) { Text("Save") }
                Button(onClick = onDismiss) { Text("Cancel") }
            }
        }
    }
}

private fun parseCsv(text: String): Set<String>? {
    val parts = text.split(',').map { it.trim() }.filter { it.isNotEmpty() }
    return parts.toSet().ifEmpty { null }
}

private const val MS_PER_SEC = 1_000L
private const val MIN_TIMEOUT_SEC = 5f
private const val MAX_TIMEOUT_SEC = 300f
private const val TRUNCATED_HEX_CHARS = 8
