package com.privacymesh.core.network

import com.privacymesh.core.routing.RoutingProfile
import kotlinx.coroutines.flow.Flow

/**
 * Persisted routing profile and contribution toggles.
 * Contribution roles MUST default OFF (opt-in).
 *
 * Platform stores: Android DataStore, JVM properties file under ~/.config/privacymesh.
 */
interface MeshPreferences {
    val profileFlow: Flow<RoutingProfile>
    val meshRelay: Flow<Boolean>
    val torRelay: Flow<Boolean>
    val torBridge: Flow<Boolean>
    val mailbox: Flow<Boolean>
    val internetRelay: Flow<Boolean>
    val cachedProfile: RoutingProfile
    suspend fun profile(): RoutingProfile
    suspend fun setProfile(profile: RoutingProfile)
    suspend fun setFlag(keyName: String, value: Boolean)

    companion object {
        const val KEY_MESH_RELAY = "mesh_relay"
        const val KEY_TOR_RELAY = "tor_relay"
        const val KEY_TOR_BRIDGE = "tor_bridge"
        const val KEY_MAILBOX = "mailbox"
        const val KEY_INTERNET_RELAY = "internet_relay"
    }
}
