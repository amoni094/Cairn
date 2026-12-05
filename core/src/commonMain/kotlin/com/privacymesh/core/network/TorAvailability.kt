package com.privacymesh.core.network

/**
 * Reachability of a local Tor SOCKS port. Never probes desktop inbound :1080
 * (this app's own SOCKS listener) — that is not Tor.
 */
interface TorAvailability {
    /** Null if Tor is not reachable. May probe; results are typically cached. */
    suspend fun endpoint(): TorEndpoint?

    fun isUp(): Boolean
}

data class TorEndpoint(val host: String, val port: Int)

object TorSocksPorts {
    const val SYSTEM_TOR = 9050
    const val TOR_BROWSER = 9150
    /** Desktop app SOCKS inbound — never treat as Tor. */
    const val APP_INBOUND = 1080
    val PROBE_ORDER: List<Int> = listOf(SYSTEM_TOR, TOR_BROWSER)
}

/**
 * Circuit isolation usernames for Tor IsolateSOCKSAuth (RFC 1929).
 *
 * System Tor must have `IsolateSOCKSAuth` on SocksPort (default on modern Tor):
 * a distinct username yields a distinct circuit / exit IP.
 */
object TorIsolate {
    const val RENDEZVOUS = "rendezvous"
    const val PASSWORD = "x"
    const val MESH_PORT = 7788

    fun meshUsername(destMeshId: ByteArray): String = toHex(destMeshId)

    fun probeUsername(nonce: ByteArray): String {
        val n = if (nonce.size >= 8) nonce.copyOfRange(0, 8) else nonce
        return "probe-" + toHex(n)
    }

    fun hostname(destMeshId: ByteArray): String = toHex(destMeshId) + ".mesh"

    fun toHex(bytes: ByteArray): String {
        val digits = HEX_DIGITS
        return buildString(bytes.size * 2) {
            for (b in bytes) {
                val v = b.toInt() and 0xff
                append(digits[v ushr 4])
                append(digits[v and 0x0f])
            }
        }
    }

    private const val HEX_DIGITS = "0123456789abcdef"
}
