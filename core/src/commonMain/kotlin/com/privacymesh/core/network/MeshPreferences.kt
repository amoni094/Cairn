package com.privacymesh.core.network

import com.privacymesh.core.routing.AdvancedRoutingConfig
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
    /** Wait until [cachedProfile] is hydrated from disk. Sync stores complete immediately. */
    suspend fun awaitProfileLoaded() {}
    suspend fun setProfile(profile: RoutingProfile)
    suspend fun setFlag(keyName: String, value: Boolean)

    /**
     * Load persisted advanced routing config. Missing or corrupt storage returns
     * [AdvancedRoutingConfig.DEFAULT] (identical to pre-config PathSelector behaviour).
     */
    suspend fun advancedRoutingConfig(): AdvancedRoutingConfig

    /**
     * Persist [config] as JSON. Does not bypass AU hard-reject, Sphinx, ReplayCache,
     * or envelope encryption — those are enforced in PathSelector / DraftQueue.
     */
    suspend fun setAdvancedRoutingConfig(config: AdvancedRoutingConfig)

    companion object {
        const val KEY_MESH_RELAY = "mesh_relay"
        const val KEY_TOR_RELAY = "tor_relay"
        const val KEY_TOR_BRIDGE = "tor_bridge"
        const val KEY_MAILBOX = "mailbox"
        const val KEY_INTERNET_RELAY = "internet_relay"
        const val KEY_ADVANCED_ROUTING = "advanced_routing"
    }
}
