package com.privacymesh.core.routing

import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Running loop-probe stats used by [PathSelector] diversity checks.
 *
 * TODO: send a Sphinx loop to self and record [LoopProbeResult] RTT / failure.
 * This skeleton only stores results when [record] is called.
 */
data class LoopProbeResult(
    val peerId: ByteArray,
    val rttMs: Long,
    val failed: Boolean,
)

@Singleton
class LoopProbeTracker @Inject constructor() {
    private val samples = ConcurrentHashMap<String, ArrayDeque<LoopProbeResult>>()

    /** True after at least one [record] call. Starts false — PathSelector must not hard-reject on empty stats. */
    @Volatile
    var hasSamples: Boolean = false
        private set

    fun record(result: LoopProbeResult) {
        hasSamples = true
        val key = hex(result.peerId)
        val deque = samples.getOrPut(key) { ArrayDeque() }
        synchronized(deque) {
            deque.addLast(result)
            while (deque.size > CAP) deque.removeFirst()
        }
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
        const val DEFAULT_RTT_MS = 50L
    }
}
