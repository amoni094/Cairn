package com.privacymesh.core.network

import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

actual class TorConnectedSocket internal constructor(private val socket: Socket) {
    actual fun writeFully(bytes: ByteArray) {
        val out = socket.getOutputStream()
        out.write(bytes)
        out.flush()
    }

    actual fun readFully(count: Int): ByteArray {
        val buf = ByteArray(count)
        DataInputStream(socket.getInputStream()).readFully(buf)
        return buf
    }

    actual fun close() {
        runCatching { socket.close() }
    }
}

internal actual suspend fun openTcp(host: String, port: Int, timeoutMs: Int): Result<TorConnectedSocket> =
    withContext(Dispatchers.IO) {
        runCatching {
            val socket = Socket()
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            socket.soTimeout = timeoutMs
            TorConnectedSocket(socket)
        }
    }

internal actual fun tcpProbe(host: String, port: Int, timeoutMs: Int): Boolean {
    return try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            true
        }
    } catch (_: Exception) {
        false
    }
}
