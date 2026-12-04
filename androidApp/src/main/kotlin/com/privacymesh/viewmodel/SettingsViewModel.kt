package com.privacymesh.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.bearers.TorBearerManager
import com.privacymesh.core.routing.RoutingProfile
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class SettingsUiState(
    val profile: RoutingProfile = RoutingProfile.MAX_PRIVACY,
    val meshRelay: Boolean = false,
    val torRelay: Boolean = false,
    val torBridge: Boolean = false,
    val mailbox: Boolean = false,
    val internetRelay: Boolean = false,
)

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val preferences: MeshPreferences,
    private val tor: TorBearerManager,
) : ViewModel() {
    val profile: StateFlow<RoutingProfile> = preferences.profileFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5_000),
        RoutingProfile.MAX_PRIVACY,
    )
    val meshRelay = preferences.meshRelay.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)
    val torRelay = preferences.torRelay.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)
    val torBridge = preferences.torBridge.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)
    val mailbox = preferences.mailbox.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)
    val internetRelay = preferences.internetRelay.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5_000),
        false,
    )

    fun setProfile(profile: RoutingProfile) {
        viewModelScope.launch { preferences.setProfile(profile) }
    }

    fun setMeshRelay(on: Boolean) {
        viewModelScope.launch { preferences.setFlag(MeshPreferences.KEY_MESH_RELAY, on) }
    }

    fun setTorRelay(on: Boolean) {
        viewModelScope.launch {
            preferences.setFlag(MeshPreferences.KEY_TOR_RELAY, on)
            tor.enabledByUser = on
        }
    }

    fun setTorBridge(on: Boolean) {
        viewModelScope.launch { preferences.setFlag(MeshPreferences.KEY_TOR_BRIDGE, on) }
    }

    fun setMailbox(on: Boolean) {
        viewModelScope.launch { preferences.setFlag(MeshPreferences.KEY_MAILBOX, on) }
    }

    fun setInternetRelay(on: Boolean) {
        viewModelScope.launch { preferences.setFlag(MeshPreferences.KEY_INTERNET_RELAY, on) }
    }
}
