package com.privacymesh.desktop.di

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.NaclBridge
import com.privacymesh.core.crypto.ReplayCache
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.db.AppDatabase
import com.privacymesh.core.messaging.ConversationManager
import com.privacymesh.core.messaging.DraftQueue
import com.privacymesh.core.messaging.LxmfSealedEnvelope
import com.privacymesh.core.messaging.MessageRepository
import com.privacymesh.core.network.AnnounceHandler
import com.privacymesh.core.network.BearerManager
import com.privacymesh.core.network.CoverTrafficEmitter
import com.privacymesh.core.network.DummyPartnerEmitter
import com.privacymesh.core.network.DummyPartnerGate
import com.privacymesh.core.network.InboundPacketHandler
import com.privacymesh.core.network.JvmTorAvailability
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.MixCapableTracker
import com.privacymesh.core.network.ReticulumBridge
import com.privacymesh.core.network.TorAvailability
import com.privacymesh.core.routing.AdvancedRoutingConfig
import com.privacymesh.core.routing.BearerDiversityScorer
import com.privacymesh.core.routing.CompellabilityScorer
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.LoopProbeDispatcher
import com.privacymesh.core.routing.LoopProbeTracker
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.wipe
import com.privacymesh.desktop.bearers.TcpBearerManager
import com.privacymesh.desktop.bearers.TorBearerManager
import com.privacymesh.desktop.bootstrap.BootstrapClient
import com.privacymesh.desktop.daemon.DesktopDaemon
import com.privacymesh.desktop.prefs.FileMeshPreferences
import com.privacymesh.desktop.tun.DesktopTunnelConfig
import com.privacymesh.desktop.tun.DesktopTunnelManager
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import org.koin.dsl.module

/**
 * Manual Koin graph. Core types are constructed here; core never imports desktop.
 */
object DesktopModule {
    private fun configDir(): File {
        val home = System.getProperty("user.home") ?: "."
        return File(home, ".config/privacymesh").also { it.mkdirs() }
    }

    val module = module {
        single { NaclBridge() }
        single { KeyManager(get(), configDir().absolutePath) }
        single<MeshPreferences> { FileMeshPreferences(configDir()) }
        single { openEncryptedDatabase(get(), configDir().absolutePath) }
        single { MixCapableTracker() }
        single { LoopProbeTracker() }
        single { CompellabilityScorer() }
        single { BearerDiversityScorer() }
        single { AdvancedRoutingConfig.DEFAULT }
        single { PathSelector(get(), get(), get(), get()) }
        single { SphinxLayer(get()) }
        single { LoopProbeDispatcher(get(), get(), get(), get(), get(), get(), get()) }
        single { LxmfSealedEnvelope() }
        single { get<AppDatabase>().conversationDao() }
        single { get<AppDatabase>().messageDao() }
        single { get<AppDatabase>().peerDao() }
        single { get<AppDatabase>().replayTagDao() }
        single { ReplayCache(get()) }
        single { ConversationManager(get()) }
        single { MessageRepository(get()) }
        single { DummyPartnerGate() }
        single { DummyPartnerEmitter(get(), get(), get(), get(), get(), get(), get()) }
        single { DraftQueue(get(), get(), get(), get(), get(), get(), get(), get(), get(), get(), get()) }
        single { AnnounceHandler(get(), get(), get(), get()) }
        single { ReticulumBridge(isLowRam = false) }
        single { TcpBearerManager() }
        single<TorAvailability> { JvmTorAvailability() }
        single { TorBearerManager(get()) }
        single {
            val prefs = get<MeshPreferences>()
            BearerManager(
                listOf(get<TcpBearerManager>(), get<TorBearerManager>()),
                profileProvider = { prefs.cachedProfile },
                torAvailability = get(),
            )
        }
        single { InboundPacketHandler(get(), get(), get(), get(), get(), get()) }
        single { CoverTrafficEmitter(get(), get(), get(), get(), get()) }
        single<BootstrapClient?> { null } // disabled by default; set serverHost to enable
        single { DesktopDaemon(get(), get(), get(), get(), get(), get(), get(), get(), get(), get(), get(), get(), get()) }
        single {
            DesktopTunnelManager(
                config = DesktopTunnelConfig(),
                daemon = get(),
                scope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
                preferences = get(),
            )
        }
    }

    /**
     * Passphrase unwrap is suspend; Koin `single {}` is not. Isolated here so the
     * graph lambda itself does not nest runBlocking.
     */
    private fun openEncryptedDatabase(keys: KeyManager, path: String): AppDatabase {
        val pass = runBlocking(Dispatchers.IO) {
            when (val r = keys.databasePassphrase()) {
                is AppResult.Success -> r.value
                is AppResult.Failure -> error("database passphrase unavailable: ${r.message}")
            }
        }
        try {
            return AppDatabase(path, pass)
        } finally {
            pass.wipe()
        }
    }
}
