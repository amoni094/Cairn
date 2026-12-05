package com.privacymesh.desktop.bootstrap

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

class BootstrapClient(
    private val serverHost: String,
    private val serverPort: Int = BootstrapServer.DEFAULT_PORT,
) {
    data class DiscoveredPeer(val ip: String, val port: Int, val announce: ByteArray)

    fun register(announce: ByteArray) {
        require(announce.size == 32) { "announce must be 32 bytes" }
        runCatching {
            DatagramSocket().use { s ->
                val dest = InetAddress.getByName(serverHost)
                val pkt = DatagramPacket(announce, announce.size, dest, serverPort)
                s.send(pkt)
            }
        }
    }

    fun queryPeers(): List<DiscoveredPeer> {
        val query = byteArrayOf(0x01)
        return runCatching {
            DatagramSocket().use { s ->
                s.soTimeout = 3_000
                val dest = InetAddress.getByName(serverHost)
                s.send(DatagramPacket(query, query.size, dest, serverPort))
                val buf = ByteArray(200 * 38)
                val resp = DatagramPacket(buf, buf.size)
                s.receive(resp)
                val data = resp.data.copyOf(resp.length)
                val peers = mutableListOf<DiscoveredPeer>()
                var i = 0
                while (i + 38 <= data.size) {
                    val ip = "${data[i].toInt() and 0xff}.${data[i + 1].toInt() and 0xff}.${data[i + 2].toInt() and 0xff}.${data[i + 3].toInt() and 0xff}"
                    val port = ((data[i + 4].toInt() and 0xff) shl 8) or (data[i + 5].toInt() and 0xff)
                    val ann = data.copyOfRange(i + 6, i + 38)
                    peers += DiscoveredPeer(ip, port, ann)
                    i += 38
                }
                peers
            }
        }.getOrElse { emptyList() }
    }
}
