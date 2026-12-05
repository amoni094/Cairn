package com.privacymesh.core.routing

import com.privacymesh.core.crypto.SphinxLayer
import java.util.ArrayDeque
import java.util.LinkedHashMap
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Running loop-probe stats used by [PathSelector] diversity checks.
 *
 * Samples are per-peer. [hasSamplesFor] is the gate PathSelector uses before
 * applying loop-fail / RTT hard-rejects — a probe of peer A must not make
 * peer B look healthy.
 *
 * Pending ACKs are keyed by the 16-byte nonce generated at send time. RTT is
 * always `now - sentAtMs` from that local record — never the payload timestamp.
 */
data class LoopProbeResult(
    val peerId: ByteArray,
    val rttMs: Long,
    val failed: Boolean,
)

internal data class ProbeRecord(
    val sentAtMs: Long,
    val hopMeshIds: List<ByteArray>,
)

@Singleton
class LoopProbeTracker @Inject constructor() {
    private val samples = ConcurrentHashMap<String, ArrayDeque<LoopProbeResult>>()
    private val pending = LinkedHashMap<String, ProbeRecord>(16, 0.75f, false)

    /** True after at least one [record] for any peer. Prefer [hasSamplesFor]. */
    val hasSamples: Boolean
        get() = samples.values.any { deque -> synchronized(deque) { deque.isNotEmpty() } }

    /** True only if [meshId] itself has at least one recorded sample. */
    fun hasSamplesFor(meshId: ByteArray): Boolean {
        val deque = samples[hex(meshId)] ?: return false
        synchronized(deque) { return deque.isNotEmpty() }
    }

    /** Hex-key form of [hasSamplesFor] for callers that already hex the id. */
    fun hasSamplesFor(meshId: String): Boolean {
        val deque = samples[meshId] ?: return false
        synchronized(deque) { return deque.isNotEmpty() }
    }

    fun record(result: LoopProbeResult) {
        val key = hex(result.peerId)
        val deque = samples.getOrPut(key) { ArrayDeque() }
        synchronized(deque) {
            deque.addLast(result)
            while (deque.size > CAP) deque.removeFirst()
        }
    }

    /**
     * Remember a probe just sent. Oldest entries are evicted at [MAX_PENDING]
     * and counted as timeouts so a flood cannot pin honest hops in-flight.
     */
    fun rememberProbe(
        nonce: ByteArray,
        hopMeshIds: List<ByteArray>,
        sentAtMs: Long = System.currentTimeMillis(),
    ) {
        if (nonce.size != LoopProbeDispatcher.NONCE_LEN) return
        val rec = ProbeRecord(
            sentAtMs = sentAtMs,
            hopMeshIds = hopMeshIds.map { it.copyOf() },
        )
        val evicted = ArrayList<ProbeRecord>(1)
        synchronized(pending) {
            pending[hex(nonce)] = rec
            while (pending.size > MAX_PENDING) {
                val eldest = pending.entries.iterator().next()
                pending.remove(eldest.key)
                evicted += eldest.value
            }
        }
        evicted.forEach { recordTimeout(it.hopMeshIds) }
    }

    fun hasPendingNonce(nonce: ByteArray): Boolean {
        if (nonce.size != LoopProbeDispatcher.NONCE_LEN) return false
        synchronized(pending) { return pending.containsKey(hex(nonce)) }
    }

    /**
     * Validate [payload] against the pending-nonce map. Unknown / replayed
     * nonces are dropped. RTT is computed from the stored [ProbeRecord], not
     * the wire timestamp. Hop ids come from the stored record, not the payload.
     *
     * @return true if a success sample was recorded
     */
    fun recordAck(payload: ByteArray): Boolean {
        if (payload.size < LoopProbeDispatcher.NONCE_LEN) return false
        val nonce = payload.copyOfRange(
            LoopProbeDispatcher.NONCE_OFFSET,
            LoopProbeDispatcher.NONCE_OFFSET + LoopProbeDispatcher.NONCE_LEN,
        )
        val rec = synchronized(pending) { pending.remove(hex(nonce)) } ?: return false
        val rtt = System.currentTimeMillis() - rec.sentAtMs
        if (rtt < 0L || rtt > ACK_TIMEOUT_MS) {
            recordTimeout(rec.hopMeshIds)
            return false
        }
        rec.hopMeshIds.forEach { id ->
            record(LoopProbeResult(peerId = id, rttMs = rtt, failed = false))
        }
        return true
    }

    fun recordTimeout(hopMeshIds: List<ByteArray>) {
        hopMeshIds.forEach { id ->
            record(LoopProbeResult(peerId = id.copyOf(), rttMs = 0L, failed = true))
        }
    }

    /** If [nonce] is still pending, remove it and count the hops as lost. */
    fun expireNonce(nonce: ByteArray) {
        if (nonce.size != LoopProbeDispatcher.NONCE_LEN) return
        val rec = synchronized(pending) { pending.remove(hex(nonce)) } ?: return
        recordTimeout(rec.hopMeshIds)
    }

    /** Drop pending probes (daemon stop). Samples stay so PathSelector can use them. */
    fun clearAll() {
        synchronized(pending) { pending.clear() }
    }

    fun expireStale(nowMs: Long = System.currentTimeMillis()) {
        val expired = ArrayList<ProbeRecord>()
        synchronized(pending) {
            val it = pending.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (nowMs - e.value.sentAtMs > ACK_TIMEOUT_MS) {
                    expired += e.value
                    it.remove()
                }
            }
        }
        expired.forEach { recordTimeout(it.hopMeshIds) }
    }

    fun failRate(peerId: ByteArray): Double {
        val deque = samples[hex(peerId)] ?: return 0.0
        synchronized(deque) {
            if (deque.isEmpty()) return 0.0
            return deque.count { it.failed }.toDouble() / deque.size
        }
    }

    fun rttP99Ms(peerId: ByteArray): Long {
        val deque = samples[hex(peerId)] ?: return DEFAULT_RTT_MS
        synchronized(deque) {
            if (deque.isEmpty()) return DEFAULT_RTT_MS
            val sorted = deque.map { it.rttMs }.sorted()
            val idx = ((sorted.size - 1) * 0.99).toInt().coerceIn(0, sorted.lastIndex)
            return sorted[idx]
        }
    }

    private fun hex(id: ByteArray) = id.joinToString("") { b -> "%02x".format(b) }

    companion object {
        const val CAP = 100
        const val MAX_PENDING = 100
        const val DEFAULT_RTT_MS = 50L
        const val ACK_TIMEOUT_MS = 60_000L
    }
}
