package com.privacymesh.viewmodel

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.privacymesh.core.network.MeshDaemon
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.bearers.TorBearerManager
import com.privacymesh.core.routing.RoutingProfile
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Contribution flags (opt-in) and routing profile. */
@HiltViewModel
class SettingsViewModel @Inject constructor(
    @ApplicationContext private val app: Context,
    private val preferences: MeshPreferences,
    private val tor: TorBearerManager,
) : ViewModel() {
    val profile: StateFlow<RoutingProfile> = preferences.profileFlow.hot(RoutingProfile.MAX_PRIVACY)
    val meshRelay = preferences.meshRelay.hot(false)
    val torRelay = preferences.torRelay.hot(false)
    val torBridge = preferences.torBridge.hot(false)
    val mailbox = preferences.mailbox.hot(false)
    val internetRelay = preferences.internetRelay.hot(false)

    fun setProfile(profile: RoutingProfile) {
        viewModelScope.launch { preferences.setProfile(profile) }
    }

    fun setMeshRelay(on: Boolean) = setFlag(MeshPreferences.KEY_MESH_RELAY, on)

    fun setTorRelay(on: Boolean) {
        viewModelScope.launch {
            preferences.setFlag(MeshPreferences.KEY_TOR_RELAY, on)
            tor.enabledByUser = on
        }
    }

    fun setTorBridge(on: Boolean) = setFlag(MeshPreferences.KEY_TOR_BRIDGE, on)
    fun setMailbox(on: Boolean) = setFlag(MeshPreferences.KEY_MAILBOX, on)
    fun setInternetRelay(on: Boolean) = setFlag(MeshPreferences.KEY_INTERNET_RELAY, on)

    fun rotateIdentity() {
        viewModelScope.launch {
            val daemon = MeshDaemon.instance()
            if (daemon != null) daemon.rotateIdentity()
            else MeshDaemon.requestRotateIdentity(app)
        }
    }

    private fun setFlag(key: String, on: Boolean) {
        viewModelScope.launch { preferences.setFlag(key, on) }
    }

    private fun <T> Flow<T>.hot(initial: T): StateFlow<T> =
        stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), initial)
}
