package com.privacymesh.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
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
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.privacymesh.core.routing.AdvancedRoutingConfig
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.routing.HopCipherSuite
import com.privacymesh.core.routing.HopConstraint
import com.privacymesh.core.routing.RoutingTable
import com.privacymesh.viewmodel.AdvancedConfigViewModel

/**
 * Advanced routing configuration. Cannot disable AU hard-reject, Sphinx, ReplayCache,
 * envelope encryption, or zero-hop (direct) paths.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AdvancedConfigScreen(
    onBack: () -> Unit,
    vm: AdvancedConfigViewModel = hiltViewModel(),
) {
    val config by vm.uiState.collectAsStateWithLifecycle()
    var editor by remember { mutableStateOf<RoutingTable?>(null) }
    var showNew by remember { mutableStateOf(false) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Advanced Config") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = null)
                    }
                },
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = { showNew = true }) {
                Icon(Icons.Outlined.Add, contentDescription = "Add routing table")
            }
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text("Global bearer exclusions", style = MaterialTheme.typography.titleMedium)
            Text(
                "AU jurisdiction is always excluded on every hop and cannot be disabled. " +
                    "Selected chips are excluded bearers.",
                style = MaterialTheme.typography.bodySmall,
            )
            BearerChips(config.globalExcludedBearers, vm::updateGlobalExclusions)
            Text("Entry hop bearer forcing", style = MaterialTheme.typography.titleMedium)
            Text("Empty = no constraint.", style = MaterialTheme.typography.bodySmall)
            BearerChips(config.globalForcedEntryBearers, vm::updateForcedEntry)
            Text("Exit hop bearer forcing", style = MaterialTheme.typography.titleMedium)
            BearerChips(config.globalForcedExitBearers, vm::updateForcedExit)
            Text("Route approval", style = MaterialTheme.typography.titleMedium)
            ListItem(
                headlineContent = { Text("Require approval before sending") },
                trailingContent = {
                    Switch(
                        checked = config.requireRouteApproval,
                        onCheckedChange = vm::toggleRouteApproval,
                    )
                },
            )
            val timeoutSec = (config.approvalTimeoutMs / MS_PER_SEC).toInt()
            Text("Approval timeout: ${timeoutSec}s")
            Slider(
                value = timeoutSec.toFloat(),
                onValueChange = { vm.updateApprovalTimeout((it.toLong() * MS_PER_SEC)) },
                valueRange = MIN_TIMEOUT_SEC..MAX_TIMEOUT_SEC,
            )
            Text("Hop count: ${config.maxHops}")
            if (config.maxHops < AdvancedRoutingConfig.DEFAULT_HOPS) {
                Text(
                    "Warning: fewer than 3 hops weakens mix unlinkability. Minimum 1 MIX hop still applies.",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Slider(
                value = config.maxHops.toFloat(),
                onValueChange = { vm.updateMaxHops(it.toInt()) },
                valueRange = 1f..RoutingTable.MAX_HOPS.toFloat(),
                steps = RoutingTable.MAX_HOPS - 2,
            )
            Text("Per-destination routing tables", style = MaterialTheme.typography.titleMedium)
            config.routingTables.forEach { table ->
                val hex = RoutingTable.meshIdToHex(table.destinationMeshId)
                ListItem(
                    headlineContent = { Text(hex.take(TRUNCATED_HEX_CHARS) + "…") },
                    supportingContent = { Text("${table.hopCount} hops") },
                    trailingContent = {
                        Row {
                            IconButton(onClick = { editor = table }) {
                                Icon(Icons.Outlined.Edit, contentDescription = "Edit")
                            }
                            IconButton(onClick = { vm.deleteRoutingTable(table.destinationMeshId) }) {
                                Icon(Icons.Outlined.Delete, contentDescription = "Delete")
                            }
                        }
                    },
                )
            }
        }
    }
    if (showNew) {
        RoutingTableEditorDialog(
            initial = null,
            onDismiss = { showNew = false },
            onSave = {
                vm.upsertRoutingTable(it)
                showNew = false
            },
        )
    }
    editor?.let { table ->
        RoutingTableEditorDialog(
            initial = table,
            onDismiss = { editor = null },
            onSave = {
                vm.upsertRoutingTable(it)
                editor = null
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun BearerChips(selected: Set<BearerType>, onChange: (Set<BearerType>) -> Unit) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        BearerType.entries.forEach { bearer ->
            FilterChip(
                selected = bearer in selected,
                onClick = {
                    onChange(if (bearer in selected) selected - bearer else selected + bearer)
                },
                label = { Text(bearer.displayName) },
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RoutingTableEditorDialog(
    initial: RoutingTable?,
    onDismiss: () -> Unit,
    onSave: (RoutingTable) -> Unit,
) {
    var hex by remember {
        mutableStateOf(initial?.let { RoutingTable.meshIdToHex(it.destinationMeshId) } ?: "")
    }
    var hopCount by remember { mutableStateOf(initial?.hopCount ?: AdvancedRoutingConfig.DEFAULT_HOPS) }
    var constraints by remember {
        mutableStateOf(initial?.hopConstraints ?: defaultConstraints(hopCount))
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "New routing table" else "Edit routing table") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(
                    value = hex,
                    onValueChange = { hex = it },
                    label = { Text("Destination mesh id (32 hex chars)") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Text("Hops: $hopCount")
                Slider(
                    value = hopCount.toFloat(),
                    onValueChange = { v ->
                        hopCount = v.toInt()
                        constraints = defaultConstraints(hopCount)
                    },
                    valueRange = 1f..RoutingTable.MAX_HOPS.toFloat(),
                    steps = RoutingTable.MAX_HOPS - 2,
                )
                constraints.forEachIndexed { index, hop ->
                    Text("Hop $index", style = MaterialTheme.typography.titleSmall)
                    Text("Required bearers")
                    BearerChips(hop.requiredBearerTypes.orEmpty()) { next ->
                        constraints = constraints.toMutableList().also {
                            it[index] = hop.copy(requiredBearerTypes = next.ifEmpty { null })
                        }
                    }
                    Text("Excluded bearers")
                    BearerChips(hop.excludedBearerTypes.orEmpty()) { next ->
                        constraints = constraints.toMutableList().also {
                            it[index] = hop.copy(excludedBearerTypes = next.ifEmpty { null })
                        }
                    }
                    OutlinedTextField(
                        value = hop.requiredJurisdictions?.joinToString(",") ?: "",
                        onValueChange = { text ->
                            val set = parseCsv(text)
                            constraints = constraints.toMutableList().also {
                                it[index] = hop.copy(requiredJurisdictions = set)
                            }
                        },
                        label = { Text("Required jurisdictions (CSV, AU ignored)") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = hop.excludedJurisdictions?.joinToString(",") ?: "",
                        onValueChange = { text ->
                            val set = parseCsv(text)
                            constraints = constraints.toMutableList().also {
                                it[index] = hop.copy(excludedJurisdictions = set)
                            }
                        },
                        label = { Text("Excluded jurisdictions") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text("Cipher: ${hop.cipherSuite ?: HopCipherSuite.DEFAULT}")
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        HopCipherSuite.entries.forEach { suite ->
                            FilterChip(
                                selected = (hop.cipherSuite ?: HopCipherSuite.DEFAULT) == suite,
                                onClick = {
                                    constraints = constraints.toMutableList().also {
                                        it[index] = hop.copy(cipherSuite = suite)
                                    }
                                },
                                label = { Text(suite.name) },
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val id = RoutingTable.meshIdFromHex(hex) ?: return@TextButton
                    onSave(RoutingTable(id, constraints, hopCount))
                },
            ) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

private fun defaultConstraints(hopCount: Int): List<HopConstraint> =
    List(hopCount) { i -> HopConstraint(hopIndex = i) }

private fun parseCsv(text: String): Set<String>? {
    val parts = text.split(',').map { it.trim() }.filter { it.isNotEmpty() }
    return parts.toSet().ifEmpty { null }
}

private const val MS_PER_SEC = 1_000L
private const val MIN_TIMEOUT_SEC = 5f
private const val MAX_TIMEOUT_SEC = 300f
private const val TRUNCATED_HEX_CHARS = 8
