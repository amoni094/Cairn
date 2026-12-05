package com.privacymesh.tunnel

import kotlinx.coroutines.CoroutineScope

/**
 * Bidirectional byte pipe used by SOCKS5 negotiation in common code.
 */
interface ByteChannel {
    /**
     * Read up to [length] bytes into [buffer] at [offset].
     * Returns the number of bytes read, or -1 on EOF.
     */
    suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int

    /** Write all of [bytes]. */
    suspend fun writeFully(bytes: ByteArray)

    /** Close the underlying socket. */
    fun close()
}

/**
 * Platform TCP listen socket. JVM/Android actuals wrap `ServerSocketChannel`.
 *
 * Extra JVM member [bindChannel] returns the NIO channel for platform TUN code.
 */
expect class TcpServer(host: String, port: Int) {
    val host: String
    val port: Int

    /** Bind the listening socket. */
    fun bind()

    /**
     * Accept clients until [close] or [scope] cancellation.
     * Each accepted socket is delivered to [onAccept] as a [ByteChannel].
     */
    suspend fun acceptLoop(scope: CoroutineScope, onAccept: suspend (ByteChannel) -> Unit)

    /** Close the listening socket and stop [acceptLoop]. */
    fun close()
}

/** Wall-clock millis; JVM/Android actuals use `System.currentTimeMillis()`. */
internal expect fun epochMillis(): Long

/** Resolve [host] to a 4-byte IPv4 address, or null on failure / IPv6-only. */
internal expect fun resolveHostIpv4(host: String): ByteArray?
