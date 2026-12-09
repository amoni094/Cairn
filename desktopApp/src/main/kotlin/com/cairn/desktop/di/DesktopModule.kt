package com.cairn.desktop.di

import com.cairn.core.crypto.KeyManager
import com.cairn.core.crypto.NaclBridge
import com.cairn.core.crypto.ReplayCache
import com.cairn.core.crypto.SphinxLayer
import com.cairn.core.db.AppDatabase
import com.cairn.core.messaging.ConversationManager
import com.cairn.core.messaging.DraftQueue
import com.cairn.core.messaging.LxmfSealedEnvelope
import com.cairn.core.messaging.MessageRepository
import com.cairn.core.network.AnnounceHandler
import com.cairn.core.network.BearerManager
import com.cairn.core.network.CoverTrafficEmitter
import com.cairn.core.network.DummyPartnerEmitter
import com.cairn.core.network.DummyPartnerGate
import com.cairn.core.network.InboundPacketHandler
import com.cairn.core.network.JvmTorAvailability
import com.cairn.core.network.MeshPreferences
import com.cairn.core.network.MixCapableTracker
import com.cairn.core.network.ReticulumBridge
import com.cairn.core.network.TorAvailability
import com.cairn.core.routing.AdvancedRoutingConfig
import com.cairn.core.routing.BearerDiversityScorer
import com.cairn.core.routing.CompellabilityScorer
import com.cairn.core.routing.PathSelector
import com.cairn.core.routing.LoopProbeDispatcher
import com.cairn.core.routing.LoopProbeTracker
import com.cairn.core.util.AppResult
import com.cairn.core.util.wipe
import com.cairn.desktop.bearers.TcpBearerManager
import com.cairn.desktop.bearers.TorBearerManager
import com.cairn.desktop.bearers.LoraBearerManager
import com.cairn.desktop.daemon.DesktopDaemon
import com.cairn.desktop.prefs.FileMeshPreferences
import com.cairn.desktop.tun.DesktopTunnelConfig
import com.cairn.desktop.tun.DesktopTunnelManager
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
        return File(home, ".config/cairn").also { it.mkdirs() }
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
        single { TcpBearerManager.create(lanSend = false) }
        single<TorAvailability> { JvmTorAvailability() }
        single { TorBearerManager(get()) }
        single { LoraBearerManager.create() }
        single {
            val prefs = get<MeshPreferences>()
            BearerManager(
                listOf(get<TcpBearerManager>(), get<TorBearerManager>(), get<LoraBearerManager>()),
                profileProvider = { prefs.cachedProfile },
                torAvailability = get(),
            )
        }
        single { InboundPacketHandler(get(), get(), get(), get(), get(), get()) }
        single { CoverTrafficEmitter(get(), get(), get(), get(), get()) }
        single { DesktopDaemon(get(), get(), get(), get(), get(), get(), get(), get(), get(), get(), get(), get(), loraBearerManager = get()) }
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
