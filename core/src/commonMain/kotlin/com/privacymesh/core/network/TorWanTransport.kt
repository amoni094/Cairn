package com.privacymesh.core.network

fun interface DirectTcpSender {
    suspend fun send(host: String, port: Int, payload: ByteArray): Boolean
}

/**
 * WAN send path: RFC1918/loopback/link-local goes direct; everything else
 * uses Tor SOCKS5 with per-destination circuit isolation.
 */
class TorWanTransport(
    private val torAvailability: TorAvailability,
    private val socksFactory: (TorEndpoint) -> TorSocksConnector = { ep -> TorSocksClient(ep.host, ep.port) },
    private val destLookup: (ByteArray) -> Pair<String, Int> = { id ->
        TorIsolate.hostname(id) to TorIsolate.MESH_PORT
    },
    private val directSend: DirectTcpSender = DirectTcpSender { host, port, payload ->
        val sock = openTcp(host, port, DIRECT_TIMEOUT_MS).getOrNull() ?: return@DirectTcpSender false
        sock.use {
            it.writeFully(payload)
            true
        }
    },
) {
    suspend fun send(destMeshId: ByteArray, payload: ByteArray, isolateId: String? = null): Boolean {
        val (host, port) = destLookup(destMeshId)
        if (WanAddress.isLanOrLoopback(host)) {
            return directSend.send(host, port, payload)
        }
        val ep = torAvailability.endpoint() ?: return false
        val user = isolateId ?: TorIsolate.meshUsername(destMeshId)
        val sock = socksFactory(ep).connect(host, port, user).getOrNull() ?: return false
        return sock.use {
            it.writeFully(payload)
            true
        }
    }

    companion object {
        const val DIRECT_TIMEOUT_MS = 3_000
    }
}
