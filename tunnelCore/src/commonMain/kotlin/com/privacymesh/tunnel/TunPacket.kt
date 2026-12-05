package com.privacymesh.tunnel

/**
 * Parsed IPv4 packet taken from a TUN device.
 *
 * IPv6 is not supported: [parse] returns null when the version nibble is not 4.
 */
data class TunPacket(
    val raw: ByteArray,
    val protocol: IpProtocol,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false
        other as TunPacket
        if (!raw.contentEquals(other.raw)) return false
        if (protocol != other.protocol) return false
        if (!srcIp.contentEquals(other.srcIp)) return false
        if (!dstIp.contentEquals(other.dstIp)) return false
        if (srcPort != other.srcPort) return false
        if (dstPort != other.dstPort) return false
        return true
    }

    override fun hashCode(): Int {
        var result = raw.contentHashCode()
        result = 31 * result + protocol.hashCode()
        result = 31 * result + srcIp.contentHashCode()
        result = 31 * result + dstIp.contentHashCode()
        result = 31 * result + srcPort
        result = 31 * result + dstPort
        return result
    }

    companion object {
        /** Minimum IPv4 header length in bytes (IHL = 5). */
        const val IPV4_MIN_HEADER_BYTES: Int = 20

        /** IPv4 version nibble. */
        const val IPV4_VERSION: Int = 4

        /** Minimum IHL (32-bit words) for a valid IPv4 header. */
        const val IPV4_MIN_IHL: Int = 5

        /** Bytes needed after the IP header to read TCP/UDP ports. */
        const val TRANSPORT_PORT_BYTES: Int = 4

        private const val OFFSET_VERSION_IHL: Int = 0
        private const val OFFSET_FLAGS_FRAGMENT: Int = 6
        private const val OFFSET_PROTOCOL: Int = 9
        private const val OFFSET_SRC_IP: Int = 12
        private const val OFFSET_DST_IP: Int = 16
        private const val IP_ADDR_BYTES: Int = 4
        private const val NIBBLE_MASK: Int = 0x0F
        private const val BYTE_MASK: Int = 0xFF
        private const val PROTO_ICMP: Int = 1
        private const val PROTO_TCP: Int = 6
        private const val PROTO_UDP: Int = 17
        private const val SRC_PORT_OFFSET: Int = 0
        private const val DST_PORT_OFFSET: Int = 2

        /**
         * Parse an IPv4 datagram. Returns null when [raw] is shorter than 20 bytes,
         * the IP version is not 4, or the IHL is invalid.
         */
        fun parse(raw: ByteArray): TunPacket? {
            if (raw.size < IPV4_MIN_HEADER_BYTES) return null
            val versionIhl = raw[OFFSET_VERSION_IHL].toInt() and BYTE_MASK
            val version = versionIhl ushr 4
            if (version != IPV4_VERSION) return null
            val ihl = versionIhl and NIBBLE_MASK
            if (ihl < IPV4_MIN_IHL) return null
            val headerLen = ihl * 4
            if (raw.size < headerLen) return null
            val flagsAndOffset =
                ((raw[OFFSET_FLAGS_FRAGMENT].toInt() and BYTE_MASK) shl 8) or
                    (raw[OFFSET_FLAGS_FRAGMENT + 1].toInt() and BYTE_MASK)
            val moreFragments = (flagsAndOffset shr 13) and 0x1 != 0
            val fragmentOffset = flagsAndOffset and 0x1FFF
            // Drop fragments; privacy MTU is Sphinx INNER minus dest MAC and frame header.
            if (moreFragments || fragmentOffset != 0) return null
            val protoNum = raw[OFFSET_PROTOCOL].toInt() and BYTE_MASK
            val protocol = when (protoNum) {
                PROTO_TCP -> IpProtocol.TCP
                PROTO_UDP -> IpProtocol.UDP
                PROTO_ICMP -> IpProtocol.ICMP
                else -> IpProtocol.OTHER
            }
            val srcIp = raw.copyOfRange(OFFSET_SRC_IP, OFFSET_SRC_IP + IP_ADDR_BYTES)
            val dstIp = raw.copyOfRange(OFFSET_DST_IP, OFFSET_DST_IP + IP_ADDR_BYTES)
            val (srcPort, dstPort) = if (
                (protocol == IpProtocol.TCP || protocol == IpProtocol.UDP) &&
                raw.size >= headerLen + TRANSPORT_PORT_BYTES
            ) {
                val src = readPort(raw, headerLen + SRC_PORT_OFFSET)
                val dst = readPort(raw, headerLen + DST_PORT_OFFSET)
                src to dst
            } else {
                0 to 0
            }
            return TunPacket(
                raw = raw,
                protocol = protocol,
                srcIp = srcIp,
                dstIp = dstIp,
                srcPort = srcPort,
                dstPort = dstPort,
            )
        }

        private fun readPort(raw: ByteArray, offset: Int): Int {
            val hi = raw[offset].toInt() and BYTE_MASK
            val lo = raw[offset + 1].toInt() and BYTE_MASK
            return (hi shl 8) or lo
        }
    }
}

/** Layer-4 protocol carried in an IPv4 datagram. */
enum class IpProtocol {
    TCP,
    UDP,
    ICMP,
    OTHER,
}
