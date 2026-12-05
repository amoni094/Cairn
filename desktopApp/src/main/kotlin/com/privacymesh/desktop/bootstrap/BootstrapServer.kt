package com.privacymesh.desktop.bootstrap

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress

class BootstrapServer(private val port: Int = DEFAULT_PORT) {
    data class PeerEntry(
        val ip: ByteArray,
        val port: Int,
        val announce: ByteArray,
        val lastSeen: Long
    )

    private val peers = java.util.concurrent.ConcurrentHashMap<String, PeerEntry>()
    private var socket: DatagramSocket? = null

    fun start() {
        val s = DatagramSocket(port)
        socket = s
        Thread(::receiveLoop, "bootstrap-server").apply { isDaemon = true; start() }
    }

    fun stop() {
        socket?.close()
        socket = null
    }

    private fun receiveLoop() {
        val s = socket ?: return
        val buf = ByteArray(512)
        while (!s.isClosed) {
            val pkt = DatagramPacket(buf, buf.size)
            runCatching { s.receive(pkt) }.onFailure { return }
            val data = pkt.data.copyOf(pkt.length)
            when {
                data.size == 32 -> register(pkt.address, pkt.port, data)
                data.size == 1 && data[0] == 0x01.toByte() -> sendPeerList(pkt.address, pkt.port)
            }
        }
    }

    private fun register(ip: InetAddress, port: Int, announce: ByteArray) {
        if (ip is Inet6Address) return
        if (ip.address.size != 4) return
        if (peers.size >= MAX_PEERS) {
            peers.minByOrNull { it.value.lastSeen }?.key?.let { peers.remove(it) }
        }
        peers["${ip.hostAddress}:$port"] = PeerEntry(ip.address, port, announce, System.currentTimeMillis())
    }

    private fun sendPeerList(dest: InetAddress, destPort: Int) {
        val now = System.currentTimeMillis()
        peers.entries.removeIf { now - it.value.lastSeen > TTL_MS }
        val active = peers.values.filter { it.ip.size == 4 }.take(MAX_RESPONSE_PEERS)
        val resp = ByteArray(active.size * 38)
        var offset = 0
        for (entry in active) {
            if (entry.ip.size != 4) continue
            entry.ip.copyInto(resp, offset); offset += 4
            resp[offset] = ((entry.port ushr 8) and 0xff).toByte(); offset++
            resp[offset] = (entry.port and 0xff).toByte(); offset++
            entry.announce.copyInto(resp, offset); offset += 32
        }
        val pkt = DatagramPacket(resp, resp.size, dest, destPort)
        runCatching { socket?.send(pkt) }
    }

    companion object {
        const val DEFAULT_PORT = 7789
        private const val MAX_PEERS = 10_000
        private const val MAX_RESPONSE_PEERS = 200
        private const val TTL_MS = 10L * 60L * 1_000L
    }
}
