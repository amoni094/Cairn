package com.privacymesh.core.network

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import com.privacymesh.core.routing.AdvancedRoutingConfig
import com.privacymesh.core.routing.AdvancedRoutingConfigJson
import com.privacymesh.core.routing.RoutingProfile
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/**
 * DataStore-backed [MeshPreferences]. Contribution flags default true for mesh relay.
 * [cachedProfile] is loaded once at construction so VPN engine init sees persisted value.
 */
@Singleton
class AndroidMeshPreferences @Inject constructor(
    @ApplicationContext private val context: Context,
) : MeshPreferences {
    @Volatile
    override var cachedProfile: RoutingProfile = RoutingProfile.MAX_PRIVACY
        private set

    private val profileLoaded = CompletableDeferred<Unit>()

    init {
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val prefs = context.meshStore.data.first()
                cachedProfile = prefs[KEY_PROFILE]?.let {
                    runCatching { RoutingProfile.valueOf(it) }.getOrNull()
                } ?: RoutingProfile.MAX_PRIVACY
            } finally {
                profileLoaded.complete(Unit)
            }
        }
    }

    override suspend fun awaitProfileLoaded() {
        profileLoaded.await()
    }

    override val profileFlow: Flow<RoutingProfile> = context.meshStore.data.map { prefs ->
        val value = prefs[KEY_PROFILE]?.let { runCatching { RoutingProfile.valueOf(it) }.getOrNull() }
            ?: RoutingProfile.MAX_PRIVACY
        cachedProfile = value
        value
    }

    override val meshRelay: Flow<Boolean> = flag(KEY_MESH_RELAY_PREF)
    override val torRelay: Flow<Boolean> = flag(KEY_TOR_RELAY_PREF)
    override val torBridge: Flow<Boolean> = flag(KEY_TOR_BRIDGE_PREF)
    override val mailbox: Flow<Boolean> = flag(KEY_MAILBOX_PREF)
    override val internetRelay: Flow<Boolean> = flag(KEY_INTERNET_RELAY_PREF)

    override suspend fun profile(): RoutingProfile = profileFlow.first()

    override suspend fun setProfile(profile: RoutingProfile) {
        context.meshStore.edit { it[KEY_PROFILE] = profile.name }
        cachedProfile = profile
    }

    override suspend fun setFlag(keyName: String, value: Boolean) {
        val key = booleanPreferencesKey(keyName)
        context.meshStore.edit { it[key] = value }
    }

    override suspend fun advancedRoutingConfig(): AdvancedRoutingConfig {
        val raw = context.meshStore.data.map { it[KEY_ADVANCED_ROUTING_PREF] }.first()
        if (raw.isNullOrBlank()) return AdvancedRoutingConfig.DEFAULT
        return AdvancedRoutingConfigJson.decode(raw)
    }

    override suspend fun setAdvancedRoutingConfig(config: AdvancedRoutingConfig) {
        val json = AdvancedRoutingConfigJson.encode(config)
        context.meshStore.edit { it[KEY_ADVANCED_ROUTING_PREF] = json }
    }

    private fun flag(key: androidx.datastore.preferences.core.Preferences.Key<Boolean>): Flow<Boolean> =
        context.meshStore.data.map { it[key] ?: true }

    companion object {
        private val KEY_PROFILE = stringPreferencesKey("routing_profile")
        private val KEY_MESH_RELAY_PREF = booleanPreferencesKey(MeshPreferences.KEY_MESH_RELAY)
        private val KEY_TOR_RELAY_PREF = booleanPreferencesKey(MeshPreferences.KEY_TOR_RELAY)
        private val KEY_TOR_BRIDGE_PREF = booleanPreferencesKey(MeshPreferences.KEY_TOR_BRIDGE)
        private val KEY_MAILBOX_PREF = booleanPreferencesKey(MeshPreferences.KEY_MAILBOX)
        private val KEY_INTERNET_RELAY_PREF = booleanPreferencesKey(MeshPreferences.KEY_INTERNET_RELAY)
        private val KEY_ADVANCED_ROUTING_PREF = stringPreferencesKey(MeshPreferences.KEY_ADVANCED_ROUTING)
    }
}
