package com.privacymesh.core.network

/**
 * Desktop Tor reachability. Probes 127.0.0.1:9050 then :9150 with a 2s connect
 * timeout. Never 1080 (this app's SOCKS inbound).
 */
class JvmTorAvailability(
    clockMs: () -> Long = { System.currentTimeMillis() },
    canConnect: (String, Int, Int) -> Boolean = { host, port, timeoutMs -> tcpProbe(host, port, timeoutMs) },
) : CachedTorAvailability(
    host = "127.0.0.1",
    ports = TorSocksPorts.PROBE_ORDER,
    connectTimeoutMs = TorSocksClient.PROBE_TIMEOUT_MS,
    cacheTtlMs = CachedTorAvailability.CACHE_TTL_MS,
    clockMs = clockMs,
    canConnect = canConnect,
)
