package com.privacymesh.core.network

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.ReplayCache
import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.constantTimeEquals
import com.privacymesh.core.util.wipe
import kotlinx.coroutines.delay

/**
 * Local TUN/mesh ingest. Declared in :core so [InboundPacketHandler] does not
 * depend on :tunnelCore (that module already depends on :core).
 * [com.privacymesh.tunnel.MeshTunnelEngine] implements this.
 */
fun interface MeshLocalDelivery {
    suspend fun ingestFromMesh(raw: ByteArray)
}

/**
 * Inbound mix pipeline. Failures (bad MAC, replay, low-order point) are
 * dropped silently — never propagated as errors that would leak timing.
 *
 * Order: replay tag from DH only → [ReplayCache.seen] → [SphinxLayer.processHop]
 * → [ReplayCache.checkAndRemember] on success (losers of the race drop) → forward.
 */
@Singleton
class InboundPacketHandler(
    private val sphinx: SphinxLayer,
    private val replay: ReplayCache,
    private val keys: KeyManager,
    private val reticulum: ReticulumBridge,
    private var engine: MeshLocalDelivery? = null,
) {
    @Inject constructor(
        sphinx: SphinxLayer,
        replay: ReplayCache,
        keys: KeyManager,
        reticulum: ReticulumBridge,
    ) : this(sphinx, replay, keys, reticulum, null)

    /** Bind the live TUN engine after VpnService / desktop tunnel start. */
    fun bindEngine(delivery: MeshLocalDelivery) {
        engine = delivery
    }

    /** Drop the TUN engine on teardown so local delivery becomes a no-op. */
    fun unbindEngine() {
        engine = null
    }

    suspend fun handle(raw: ByteArray) {
        val packet = sphinx.decode(raw) ?: return
        val priv = when (val r = keys.identityX25519Private()) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return
        }
        try {
            val tag = sphinx.replayTag(priv, packet.alpha) ?: return
            try {
                val epoch = epochDay()
                if (replay.seen(tag, epoch)) return
                when (val peeled = sphinx.processHop(priv, packet)) {
                    is AppResult.Failure -> return
                    is AppResult.Success -> {
                        if (replay.checkAndRemember(tag, epoch)) return
                        val delayMs = bucketToDelayMs(peeled.value.delayBucket)
                        if (delayMs > 0L) delay(delayMs)
                        val us = keys.meshId().getOrNull()
                        try {
                            val dest = peeled.value.nextDestination
                            if (us != null && dest.constantTimeEquals(us)) {
                                engine?.ingestFromMesh(peeled.value.packet.payload)
                            } else {
                                reticulum.send(dest, sphinx.encode(peeled.value.packet))
                            }
                        } finally {
                            us?.wipe()
                        }
                    }
                }
            } finally {
                tag.fill(0)
            }
        } finally {
            priv.wipe()
        }
    }

    private fun epochDay(): Long = System.currentTimeMillis() / 86_400_000L

    /** bucket 0 = no delay; 1-255 = 500ms steps, capped at 30s. */
    private fun bucketToDelayMs(bucket: Int): Long {
        if (bucket == 0) return 0L
        return (bucket.toLong() * 500L).coerceAtMost(30_000L)
    }
}
