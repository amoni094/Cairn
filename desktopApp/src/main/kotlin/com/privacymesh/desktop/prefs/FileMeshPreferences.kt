package com.privacymesh.desktop.prefs

import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.routing.RoutingProfile
import java.io.File
import java.util.Properties
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Properties-file [MeshPreferences] at `{configDir}/settings.properties`.
 * Contribution flags default false.
 */
class FileMeshPreferences(
    configDir: File,
) : MeshPreferences {
    private val file = File(configDir, FILE_NAME)
    private val mutex = Mutex()
    private val propsFlow = MutableStateFlow(load())

    @Volatile
    override var cachedProfile: RoutingProfile = RoutingProfile.MAX_PRIVACY
        private set

    override val profileFlow: Flow<RoutingProfile> = propsFlow.map { readProfile(it) }
    override val meshRelay: Flow<Boolean> = flag(MeshPreferences.KEY_MESH_RELAY)
    override val torRelay: Flow<Boolean> = flag(MeshPreferences.KEY_TOR_RELAY)
    override val torBridge: Flow<Boolean> = flag(MeshPreferences.KEY_TOR_BRIDGE)
    override val mailbox: Flow<Boolean> = flag(MeshPreferences.KEY_MAILBOX)
    override val internetRelay: Flow<Boolean> = flag(MeshPreferences.KEY_INTERNET_RELAY)

    override suspend fun profile(): RoutingProfile = readProfile(propsFlow.value)

    override suspend fun setProfile(profile: RoutingProfile) {
        if (profile == RoutingProfile.SOS) return
        mutex.withLock {
            val props = load()
            props.setProperty(KEY_PROFILE, profile.name)
            store(props)
            cachedProfile = profile
            propsFlow.value = props
        }
    }

    override suspend fun setFlag(keyName: String, value: Boolean) {
        mutex.withLock {
            val props = load()
            props.setProperty(keyName, value.toString())
            store(props)
            propsFlow.value = props
        }
    }

    private fun flag(key: String): Flow<Boolean> =
        propsFlow.map { it.getProperty(key, "false").toBoolean() }

    private fun readProfile(props: Properties): RoutingProfile {
        val value = props.getProperty(KEY_PROFILE)?.let {
            runCatching { RoutingProfile.valueOf(it) }.getOrNull()
        } ?: RoutingProfile.MAX_PRIVACY
        cachedProfile = value
        return value
    }

    private fun load(): Properties {
        val props = Properties()
        if (file.exists()) {
            file.inputStream().use { props.load(it) }
        }
        return props
    }

    private fun store(props: Properties) {
        file.parentFile?.mkdirs()
        file.outputStream().use { props.store(it, "privacy-mesh desktop") }
    }

    companion object {
        private const val FILE_NAME = "settings.properties"
        private const val KEY_PROFILE = "routing_profile"
    }
}
