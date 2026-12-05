package com.privacymesh.core.network

/**
 * Platform TCP stream. JVM/Android actual wraps [java.net.Socket].
 */
expect class TorConnectedSocket {
    fun writeFully(bytes: ByteArray)
    fun readFully(count: Int): ByteArray
    fun close()
}

internal expect suspend fun openTcp(host: String, port: Int, timeoutMs: Int): Result<TorConnectedSocket>

internal expect fun tcpProbe(host: String, port: Int, timeoutMs: Int): Boolean

inline fun <T> TorConnectedSocket.use(block: (TorConnectedSocket) -> T): T {
    try {
        return block(this)
    } finally {
        close()
    }
}
