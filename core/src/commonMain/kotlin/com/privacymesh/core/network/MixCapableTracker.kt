package com.privacymesh.core.network

import javax.inject.Inject
import javax.inject.Singleton

import com.privacymesh.core.util.SecureLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * In-memory directory of MIX_CAPABLE / INTERNET_CAPABLE announces.
 * Internet-only TCP/Tor nodes never enter the mix set.
 *
 * MIX_CAPABLE requires a valid Ed25519 signature, an RF inbound bearer,
 * at least two sightings, and first-seen at least [MIN_UPTIME_MS] ago.
 */
@Singleton
class MixCapableTracker @Inject constructor() {
    private val mutex = Mutex()
    private val peers = linkedMapOf<String, MixCapablePeer>()
    private val _snapshot = MutableStateFlow<List<MixCapablePeer>>(emptyList())
    val snapshot: StateFlow<List<MixCapablePeer>> = _snapshot.asStateFlow()

    suspend fun upsert(peer: MixCapablePeer) {
        mutex.withLock {
            val k = key(peer.meshId)
            val existing = peers[k]
            val now = peer.lastSeenMs
            val stored = peer.copy(
                isRfBearer = isRf(peer),
                firstSeenMs = existing?.firstSeenMs?.takeIf { it > 0L } ?: now,
                seenCount = (existing?.seenCount ?: 0) + 1,
            )
            if (k !in peers && peers.size >= MAX_PEERS) {
                val oldest = peers.minByOrNull { it.value.lastSeenMs }?.key
                if (oldest != null) peers.remove(oldest)
            }
            peers[k] = stored
            expireLocked()
            _snapshot.value = peers.values.toList()
        }
    }

    suspend fun mixSet(): List<MixCapablePeer> = mutex.withLock {
        expireLocked()
        val now = System.currentTimeMillis()
        peers.values.filter { mixEligible(it, now) }
    }

    suspend fun internetCapable(): List<MixCapablePeer> = mutex.withLock {
        expireLocked()
        peers.values.filter { it.isInternetCapable }
    }

    suspend fun get(meshId: ByteArray): MixCapablePeer? = mutex.withLock {
        peers[key(meshId)]
    }

    private fun expireLocked() {
        val cutoff = System.currentTimeMillis() - MAX_AGE_MS
        val before = peers.size
        peers.values.removeAll { it.lastSeenMs < cutoff }
        if (peers.size != before) {
            SecureLog.d("MixCapableTracker") { "expired ${before - peers.size} announces" }
        }
    }

    private fun key(id: ByteArray) = id.joinToString("") { b -> "%02x".format(b) }

    companion object {
        const val MAX_AGE_MS = 15 * 60 * 1000L
        const val MAX_PEERS = 1000
        const val MIN_UPTIME_MS = 10 * 60 * 1000L
        const val MIN_SIGHTINGS = 2

        fun isRf(peer: MixCapablePeer): Boolean = peer.isRfBearer || peer.interfaceIsRf

        fun mixEligible(peer: MixCapablePeer, now: Long = System.currentTimeMillis()): Boolean {
            return peer.isMixCapable &&
                peer.signatureValid &&
                isRf(peer) &&
                peer.seenCount >= MIN_SIGHTINGS &&
                now - peer.firstSeenMs >= MIN_UPTIME_MS
        }
    }
}
