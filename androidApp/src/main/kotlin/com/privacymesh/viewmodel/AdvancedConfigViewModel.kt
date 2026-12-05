package com.privacymesh.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.routing.AdvancedRoutingConfig
import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.routing.RoutingTable
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Loads and persists [AdvancedRoutingConfig] immediately on each mutation.
 * AU jurisdiction cannot be disabled from this ViewModel — PathSelector ignores
 * any attempt to require AU.
 */
@HiltViewModel
class AdvancedConfigViewModel @Inject constructor(
    private val preferences: MeshPreferences,
) : ViewModel() {
    private val _uiState = MutableStateFlow(AdvancedRoutingConfig.DEFAULT)
    val uiState: StateFlow<AdvancedRoutingConfig> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            _uiState.value = preferences.advancedRoutingConfig()
        }
    }

    fun updateGlobalExclusions(excluded: Set<BearerType>) {
        mutate { it.copy(globalExcludedBearers = excluded) }
    }

    fun updateForcedEntry(bearers: Set<BearerType>) {
        mutate { it.copy(globalForcedEntryBearers = bearers) }
    }

    fun updateForcedExit(bearers: Set<BearerType>) {
        mutate { it.copy(globalForcedExitBearers = bearers) }
    }

    fun toggleRouteApproval(enabled: Boolean) {
        mutate { it.copy(requireRouteApproval = enabled) }
    }

    fun updateApprovalTimeout(ms: Long) {
        val clamped = ms.coerceIn(
            AdvancedRoutingConfig.MIN_TIMEOUT_MS,
            AdvancedRoutingConfig.MAX_TIMEOUT_MS,
        )
        mutate { it.copy(approvalTimeoutMs = clamped) }
    }

    fun updateMaxHops(hops: Int) {
        val clamped = hops.coerceIn(1, RoutingTable.MAX_HOPS)
        mutate { it.copy(maxHops = clamped) }
    }

    fun upsertRoutingTable(entry: RoutingTable) {
        mutate { cfg ->
            val rest = cfg.routingTables.filterNot {
                it.destinationMeshId.contentEquals(entry.destinationMeshId)
            }
            cfg.copy(routingTables = rest + entry)
        }
    }

    fun deleteRoutingTable(destinationMeshId: ByteArray) {
        mutate { cfg ->
            cfg.copy(
                routingTables = cfg.routingTables.filterNot {
                    it.destinationMeshId.contentEquals(destinationMeshId)
                },
            )
        }
    }

    private fun mutate(transform: (AdvancedRoutingConfig) -> AdvancedRoutingConfig) {
        persist(transform(_uiState.value))
    }

    private fun persist(next: AdvancedRoutingConfig) {
        _uiState.value = next
        viewModelScope.launch {
            preferences.setAdvancedRoutingConfig(next)
        }
    }
}
