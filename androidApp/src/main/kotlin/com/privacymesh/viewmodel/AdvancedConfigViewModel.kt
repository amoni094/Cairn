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
        persist(_uiState.value.copy(globalExcludedBearers = excluded))
    }

    fun updateForcedEntry(bearers: Set<BearerType>) {
        persist(_uiState.value.copy(globalForcedEntryBearers = bearers))
    }

    fun updateForcedExit(bearers: Set<BearerType>) {
        persist(_uiState.value.copy(globalForcedExitBearers = bearers))
    }

    fun toggleRouteApproval(enabled: Boolean) {
        persist(_uiState.value.copy(requireRouteApproval = enabled))
    }

    fun updateApprovalTimeout(ms: Long) {
        val clamped = ms.coerceIn(
            AdvancedRoutingConfig.MIN_TIMEOUT_MS,
            AdvancedRoutingConfig.MAX_TIMEOUT_MS,
        )
        persist(_uiState.value.copy(approvalTimeoutMs = clamped))
    }

    fun updateMaxHops(hops: Int) {
        val clamped = hops.coerceIn(1, RoutingTable.MAX_HOPS)
        persist(_uiState.value.copy(maxHops = clamped))
    }

    fun upsertRoutingTable(entry: RoutingTable) {
        val rest = _uiState.value.routingTables.filterNot {
            it.destinationMeshId.contentEquals(entry.destinationMeshId)
        }
        persist(_uiState.value.copy(routingTables = rest + entry))
    }

    fun deleteRoutingTable(destinationMeshId: ByteArray) {
        val rest = _uiState.value.routingTables.filterNot {
            it.destinationMeshId.contentEquals(destinationMeshId)
        }
        persist(_uiState.value.copy(routingTables = rest))
    }

    private fun persist(next: AdvancedRoutingConfig) {
        _uiState.value = next
        viewModelScope.launch {
            preferences.setAdvancedRoutingConfig(next)
        }
    }
}
