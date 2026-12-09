package com.cairn.vpn

import android.content.Context
import android.content.SharedPreferences
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cairn.core.network.MeshPreferences
import com.cairn.core.routing.PathSelector
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/** Lifecycle of the device-wide Cairn VPN. */
enum class VpnState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    PERMISSION_REQUIRED,
}

/**
 * Process-local VPN flag. [MeshVpnService] writes; [VpnViewModel] observes.
 */
internal object VpnStateStore {
    private const val PREFS_NAME = "mesh_vpn_state"
    const val KEY_STATE = "vpn_state"
    const val KEY_FIRST_LAUNCH = "first_launch"

    fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun write(context: Context, state: VpnState) {
        prefs(context).edit().putString(KEY_STATE, state.name).apply()
    }

    fun read(context: Context): VpnState {
        val raw = prefs(context).getString(KEY_STATE, VpnState.DISCONNECTED.name)
        return raw?.let { runCatching { VpnState.valueOf(it) }.getOrNull() }
            ?: VpnState.DISCONNECTED
    }
}

/**
 * Connect/disconnect entry point for the VPN UI. State is a SharedPreferences
 * flag written by [MeshVpnService] so it survives configuration changes.
 */
@HiltViewModel
class VpnViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    preferences: MeshPreferences,
    private val pathSelector: PathSelector,
) : ViewModel() {

    val vpnState: StateFlow<VpnState> = callbackFlow {
        val prefs = VpnStateStore.prefs(context)
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == null || key == VpnStateStore.KEY_STATE) {
                trySend(VpnStateStore.read(context))
            }
        }
        trySend(VpnStateStore.read(context))
        prefs.registerOnSharedPreferenceChangeListener(listener)
        awaitClose { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
    }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), VpnStateStore.read(context))

    val profileName: StateFlow<String> = preferences.profileFlow
        .map { it.displayName }
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5_000),
            preferences.cachedProfile.displayName,
        )

    init {
        viewModelScope.launch {
            pathSelector.routeProposalFlow.collect { proposal ->
                // No interactive approval UI: fail closed (complete(false)) when requireRouteApproval=true.
                val requireApproval = preferences.advancedRoutingConfig().requireRouteApproval
                if (requireApproval) {
                    proposal.approval.complete(false)
                } else {
                    proposal.approval.complete(true)
                }
            }
        }
        // Auto-connect on first launch. Subsequent launches restore service state from VpnStateStore.
        val prefs = VpnStateStore.prefs(context)
        val firstLaunch = prefs.getBoolean(VpnStateStore.KEY_FIRST_LAUNCH, true)
        if (firstLaunch) {
            prefs.edit().putBoolean(VpnStateStore.KEY_FIRST_LAUNCH, false).apply()
            requestConnect()
        }
    }

    /** Starts the permission activity if needed, otherwise the VPN service. */
    fun requestConnect() {
        if (vpnState.value == VpnState.CONNECTED || vpnState.value == VpnState.CONNECTING) return
        VpnStateStore.write(context, VpnState.CONNECTING)
        MeshVpnService.start(context)
    }

    fun disconnect() {
        MeshVpnService.stop(context)
    }
}
