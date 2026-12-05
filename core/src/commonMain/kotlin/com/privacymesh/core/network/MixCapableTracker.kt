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
 */
@Singleton
class MixCapableTracker @Inject constructor() {
    private val mutex = Mutex()
    private val peers = linkedMapOf<String, MixCapablePeer>()
    private val _snapshot = MutableStateFlow<List<MixCapablePeer>>(emptyList())
    val snapshot: StateFlow<List<MixCapablePeer>> = _snapshot.asStateFlow()

    suspend fun upsert(peer: MixCapablePeer) {
        mutex.withLock {
            val mixOk = peer.isMixCapable && peer.interfaceIsRf
            val stored = peer.copy(isMixCapable = mixOk)
            val k = key(stored.meshId)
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
        peers.values.filter { it.isMixCapable && it.interfaceIsRf }
    }

    suspend fun internetCapable(): List<MixCapablePeer> = mutex.withLock {
        expireLocked()
        peers.values.filter { it.isInternetCapable }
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
    }
}
