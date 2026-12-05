package com.privacymesh.core.network

/**
 * Probes [TorSocksPorts.PROBE_ORDER] (9050 then 9150). Never 1080.
 * Caches the first reachable endpoint for [cacheTtlMs] (default 30s).
 */
open class CachedTorAvailability(
    private val host: String = "127.0.0.1",
    private val ports: List<Int> = TorSocksPorts.PROBE_ORDER,
    private val connectTimeoutMs: Int = TorSocksClient.PROBE_TIMEOUT_MS,
    private val cacheTtlMs: Long = CACHE_TTL_MS,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val canConnect: (host: String, port: Int, timeoutMs: Int) -> Boolean,
) : TorAvailability {
    @Volatile
    private var cacheAtMs: Long = 0

    @Volatile
    private var cached: TorEndpoint? = null

    @Volatile
    private var haveCache: Boolean = false

    override fun isUp(): Boolean {
        val now = clockMs()
        if (haveCache && now - cacheAtMs < cacheTtlMs) return cached != null
        return false
    }

    override suspend fun endpoint(): TorEndpoint? {
        val now = clockMs()
        if (haveCache && now - cacheAtMs < cacheTtlMs) return cached
        val found = probe()
        cached = found
        cacheAtMs = clockMs()
        haveCache = true
        return found
    }

    fun probedPorts(): List<Int> = ports.filter { it != TorSocksPorts.APP_INBOUND }

    private fun probe(): TorEndpoint? {
        for (p in ports) {
            if (p == TorSocksPorts.APP_INBOUND) continue
            if (canConnect(host, p, connectTimeoutMs)) {
                return TorEndpoint(host, p)
            }
        }
        return null
    }

    companion object {
        const val CACHE_TTL_MS = 30_000L
    }
}
