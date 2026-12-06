package com.cairn.desktop.daemon

import com.cairn.core.crypto.KeyManager
import com.cairn.core.crypto.ReplayCache
import com.cairn.core.messaging.DraftQueue
import com.cairn.core.routing.LoopProbeDispatcher
import com.cairn.core.network.AnnounceHandler
import com.cairn.core.network.BearerManager
import com.cairn.core.network.CoverTrafficEmitter
import com.cairn.core.network.InboundPacketHandler
import com.cairn.core.network.JvmTorAvailability
import com.cairn.core.network.LocalListenAddresses
import com.cairn.core.network.MeshPreferences
import com.cairn.core.network.MixCapableTracker
import com.cairn.core.network.RendezvousClient
import com.cairn.core.network.ReticulumBridge
import com.cairn.core.network.TorAvailability
import com.cairn.core.network.TorSocksClient
import com.cairn.core.network.createRendezvousHttpClient
import com.cairn.core.routing.BearerType
import com.cairn.core.routing.RoutingProfileState
import com.cairn.core.routing.RoutingTable
import com.cairn.core.util.AppResult
import com.cairn.core.util.SecureLog
import com.cairn.core.util.wipe
import com.cairn.desktop.bootstrap.BootstrapClient
import io.ktor.client.HttpClient
import kotlin.random.Random
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * JVM background mesh loop. Not an Android Service; lifetime is the Compose
 * application. Uses structured concurrency — cancelled from [stop].
 */
class DesktopDaemon(
    private val reticulum: ReticulumBridge,
    internal val bearers: BearerManager,
    private val announces: AnnounceHandler,
    private val keys: KeyManager,
    private val replayCache: ReplayCache,
    private val inbound: InboundPacketHandler,
    private val draftQueue: DraftQueue,
    private val loopProbeDispatcher: LoopProbeDispatcher,
    private val coverTraffic: CoverTrafficEmitter,
    private val preferences: MeshPreferences,
    private val tracker: MixCapableTracker,
    private val bootstrapClient: BootstrapClient? = null,
    private val torAvailability: TorAvailability = JvmTorAvailability(),
) {
    private var scope: CoroutineScope? = null
    private val lifecycle = Mutex()
    private var rotationWired = false
    private var rendezvousHttp: HttpClient? = null

    suspend fun start() = lifecycle.withLock {
        if (scope != null) return@withLock
        if (!rotationWired) {
            keys.registerRotationListener(replayCache::wipeOnKeyRotation)
            rotationWired = true
        }
        val started = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        scope = started
        bootWithBackoff(started)
    }

    private suspend fun bootWithBackoff(started: CoroutineScope) {
        var delayMs = 1_000L
        while (true) {
            val booted = runCatching {
                reticulum.start()
                replayCache.warmup()
                draftQueue.warmup()
                started.wireInbound()
                bearers.startAll()
                bootstrapClient?.let { client ->
                    runCatching {
                        val pub = when (val r = keys.identityPublicKey()) {
                            is AppResult.Success -> r.value
                            is AppResult.Failure -> error(r.message)
                        }
                        client.register(pub)
                        val foundPeers = client.queryPeers()
                        SecureLog.i(TAG) { "bootstrap: found ${foundPeers.size} peers" }
                    }.onFailure { SecureLog.w(TAG, "bootstrap contact failed") }
                }
                reticulum.announce()
                delay(Random.nextLong(500, 2_000))
                bearers.onBearerUp = { started.launch { draftQueue.flushQueued() } }
                draftQueue.flushQueued()
            }
            if (booted.isSuccess) {
                started.launch { rotateMixKeyLoop() }
                started.launch { sendSignedAnnounce() }
                started.launch { loopProbeDispatcher.runForever() }
                started.launch {
                    SecureLog.i(TAG) { "desktop daemon running" }
                }
                val profile = preferences.profile()
                val relay = preferences.meshRelay.first()
                coverTraffic.updateProfile(RoutingProfileState(profile, isMixRelay = relay))
                if (profile.usesCoverTraffic || relay) {
                    started.launch { coverTraffic.runForever() }
                }
                if (profile.rendezvousUrl != null) {
                    started.launch { rendezvousLoop() }
                }
                return
            }
            SecureLog.w(TAG, "boot failed; backing off")
            delay(delayMs + (delayMs * Random.nextDouble(0.0, 1.0)).toLong())
            delayMs = (delayMs * 2).coerceAtMost(60_000L)
        }
    }

    private suspend fun rotateMixKeyLoop() {
        while (true) {
            delay(MIX_ROTATE_MS)
            runCatching { keys.rotateMixKey() }
                .onFailure { SecureLog.w(TAG, "mix key rotation failed") }
            runCatching { sendSignedAnnounce() }
        }
    }

    private suspend fun rendezvousLoop() {
        rendezvousTick()
        while (true) {
            delay(RendezvousClient.REFRESH_INTERVAL_MS)
            rendezvousTick()
        }
    }

    private suspend fun rendezvousTick() {
        val profile = preferences.profile()
        val url = profile.rendezvousUrl ?: return
        val meshHex = keys.meshId().getOrNull()?.let { RoutingTable.meshIdToHex(it) } ?: return
        val ep = torAvailability.endpoint()
        rendezvousHttp?.close()
        val http = createRendezvousHttpClient(ep).also { rendezvousHttp = it }
        val socks = ep?.let { TorSocksClient(it.host, it.port) }
        val client = RendezvousClient(
            serverUrl = url,
            httpClient = http,
            torAvailability = torAvailability,
            profile = profile,
            torSocks = socks,
            httpFactory = ::createRendezvousHttpClient,
        )
        runCatching {
            client.refreshInto(tracker, meshHex, LocalListenAddresses.current())
        }.onFailure { SecureLog.w(TAG, "rendezvous refresh failed") }
    }

    private suspend fun sendSignedAnnounce() {
        val seed = keys.identitySeed().getOrNull() ?: return
        try {
            val mixPk = keys.mixX25519Public()
            val day = AnnounceHandler.epochDay()
            val payload = announces.buildV3(seed, mixPk, day)
            bearers.sendOnAll(ByteArray(16), payload)
            if (preferences.internetRelay.first()) {
                val relayPk = keys.identityX25519Public().getOrNull() ?: mixPk
                bearers.sendOnAll(ByteArray(16), announces.buildV3ExitAdvert(seed, relayPk, day))
            }
        } finally {
            seed.wipe()
        }
        reticulum.announce()
    }

    /**
     * Identity rotation breaks linkability to past announces but does not unlink
     * old announces already recorded by passive observers.
     */
    suspend fun rotateIdentity(): AppResult<Unit> {
        val result = keys.rotateIdentity()
        if (result is AppResult.Success) {
            sendSignedAnnounce()
        }
        return result
    }

    suspend fun stop() = lifecycle.withLock {
        bearers.stopAll()
        reticulum.shutdown()
        withContext(NonCancellable) { keys.wipeSessionKeys() }
        runCatching { rendezvousHttp?.close() }
        rendezvousHttp = null
        scope?.cancel()
        loopProbeDispatcher.stop()
        scope = null
    }

    private fun CoroutineScope.wireInbound() {
        reticulum.onPacketReceived = { raw -> launch { inbound.handle(raw) } }
        reticulum.onAnnounceReceived = { raw ->
            launch { announces.onAnnounce(raw, BearerType.INTERNET_TCP) }
        }
        bearers.attachInbound { raw ->
            launch {
                if (InboundPacketHandler.isOnionOrInner(raw)) inbound.handle(raw)
                else announces.onAnnounce(raw, BearerType.WIFI_LAN)
            }
        }
    }

    companion object {
        private const val TAG = "DesktopDaemon"
        private const val MIX_ROTATE_MS = 4L * 3600_000L
    }
}
