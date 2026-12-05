package com.privacymesh.tunnel

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ClosedChannelException
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Android TCP listen socket backed by [ServerSocketChannel].
 */
actual class TcpServer actual constructor(
    actual val host: String,
    actual val port: Int,
) {
    private var channel: ServerSocketChannel? = null
    private val clientCount = AtomicInteger(0)

    actual fun bind() {
        bindChannel()
    }

    /**
     * Bind the listening socket and return the NIO channel (non-blocking IO
     * is available via [ServerSocketChannel.configureBlocking]).
     */
    fun bindChannel(): ServerSocketChannel {
        val existing = channel
        if (existing != null && existing.isOpen) return existing
        val ch = ServerSocketChannel.open()
        ch.configureBlocking(true)
        ch.bind(InetSocketAddress(host, port))
        channel = ch
        return ch
    }

    actual suspend fun acceptLoop(
        scope: CoroutineScope,
        onAccept: suspend (ByteChannel) -> Unit,
    ) {
        val ch = channel ?: bindChannel()
        while (ch.isOpen && scope.isActive) {
            val client: SocketChannel? = try {
                withContext(Dispatchers.IO) { ch.accept() }
            } catch (_: ClosedChannelException) {
                break
            } catch (_: IOException) {
                if (!ch.isOpen) break else continue
            }
            if (client == null) continue
            if (clientCount.get() >= MAX_CLIENTS) {
                runCatching { client.close() }
                continue
            }
            client.configureBlocking(true)
            runCatching { client.socket().soTimeout = TCP_READ_TIMEOUT_MS }
            clientCount.incrementAndGet()
            scope.launch {
                val wrapped = NioByteChannel(client)
                try {
                    onAccept(wrapped)
                } finally {
                    clientCount.decrementAndGet()
                    wrapped.close()
                }
            }
        }
    }

    actual fun close() {
        val ch = channel
        channel = null
        runCatching { ch?.close() }
    }
}

internal class NioByteChannel(
    private val channel: SocketChannel,
) : ByteChannel {
    override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int =
        withContext(Dispatchers.IO) {
            val bb = ByteBuffer.wrap(buffer, offset, length)
            channel.read(bb)
        }

    override suspend fun writeFully(bytes: ByteArray) {
        withContext(Dispatchers.IO) {
            val bb = ByteBuffer.wrap(bytes)
            while (bb.hasRemaining()) {
                val n = channel.write(bb)
                if (n < 0) return@withContext
            }
        }
    }

    override fun close() {
        runCatching { channel.close() }
    }
}

internal actual fun epochMillis(): Long = System.currentTimeMillis()

internal actual fun resolveHostIpv4(host: String): ByteArray? {
    val addr = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return null
    val bytes = addr.address
    return if (bytes.size == IPV4_ADDR_LEN) bytes else null
}

private const val IPV4_ADDR_LEN: Int = 4
private const val MAX_CLIENTS = 64
private const val TCP_READ_TIMEOUT_MS = 30_000
