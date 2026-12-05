package com.privacymesh.vpn

/**
 * Minimal in-tunnel DNS stub. Queries to the VPN DNS address get NXDOMAIN.
 * TODO: Wire to mesh-aware resolver when available.
 */
internal object DnsNxdomainStub {
    private const val PROTO_UDP = 17
    private const val DNS_PORT = 53
    private const val IPV4_HEADER_LEN = 20
    private const val UDP_HEADER_LEN = 8
    private const val DNS_HEADER_LEN = 12

    fun replyIfQuery(packet: ByteArray, dnsIpv4: ByteArray): ByteArray? {
        if (dnsIpv4.size != 4) return null
        if (packet.size < IPV4_HEADER_LEN + UDP_HEADER_LEN + DNS_HEADER_LEN) return null
        if ((packet[0].toInt() ushr 4) and 0x0f != 4) return null
        if (packet[0].toInt() and 0x0f != 5) return null
        if (packet[9].toInt() and 0xff != PROTO_UDP) return null
        for (i in 0..3) {
            if (packet[16 + i] != dnsIpv4[i]) return null
        }
        val dstPort = ((packet[22].toInt() and 0xff) shl 8) or (packet[23].toInt() and 0xff)
        if (dstPort != DNS_PORT) return null
        val dnsOff = IPV4_HEADER_LEN + UDP_HEADER_LEN
        val dns = packet.copyOfRange(dnsOff, packet.size)
        val qd = ((dns[4].toInt() and 0xff) shl 8) or (dns[5].toInt() and 0xff)
        val qEnd = questionEnd(dns, qd) ?: return null
        val dnsOut = ByteArray(qEnd)
        dns.copyInto(dnsOut, 0, 0, qEnd)
        dnsOut[2] = ((dns[2].toInt() and 0x01) or 0x80).toByte()
        dnsOut[3] = 0x03
        dnsOut[6] = 0
        dnsOut[7] = 0
        dnsOut[8] = 0
        dnsOut[9] = 0
        dnsOut[10] = 0
        dnsOut[11] = 0
        val total = IPV4_HEADER_LEN + UDP_HEADER_LEN + dnsOut.size
        val out = ByteArray(total)
        packet.copyInto(out, 0, 0, IPV4_HEADER_LEN + UDP_HEADER_LEN)
        dnsOut.copyInto(out, IPV4_HEADER_LEN + UDP_HEADER_LEN)
        out[8] = 64
        for (i in 0..3) {
            out[12 + i] = packet[16 + i]
            out[16 + i] = packet[12 + i]
        }
        out[20] = packet[22]
        out[21] = packet[23]
        out[22] = packet[20]
        out[23] = packet[21]
        val udpLen = UDP_HEADER_LEN + dnsOut.size
        out[24] = ((udpLen ushr 8) and 0xff).toByte()
        out[25] = (udpLen and 0xff).toByte()
        out[26] = 0
        out[27] = 0
        out[2] = ((total ushr 8) and 0xff).toByte()
        out[3] = (total and 0xff).toByte()
        out[10] = 0
        out[11] = 0
        val sum = ipv4Checksum(out)
        out[10] = ((sum ushr 8) and 0xff).toByte()
        out[11] = (sum and 0xff).toByte()
        return out
    }

    private fun questionEnd(dns: ByteArray, qdCount: Int): Int? {
        if (qdCount < 1) return null
        var i = DNS_HEADER_LEN
        repeat(qdCount) {
            while (i < dns.size) {
                val len = dns[i].toInt() and 0xff
                when {
                    len == 0 -> {
                        i++
                        break
                    }
                    len and 0xc0 == 0xc0 -> {
                        i += 2
                        break
                    }
                    else -> i += 1 + len
                }
            }
            i += 4
            if (i > dns.size) return null
        }
        return i
    }

    private fun ipv4Checksum(header: ByteArray): Int {
        var sum = 0
        var i = 0
        while (i < IPV4_HEADER_LEN) {
            sum += ((header[i].toInt() and 0xff) shl 8) or (header[i + 1].toInt() and 0xff)
            i += 2
        }
        while (sum ushr 16 != 0) {
            sum = (sum and 0xffff) + (sum ushr 16)
        }
        return sum.inv() and 0xffff
    }
}
