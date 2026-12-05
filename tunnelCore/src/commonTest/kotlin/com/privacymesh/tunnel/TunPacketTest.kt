package com.privacymesh.tunnel

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest

class TunPacketTest {

    @Test
    fun parse_validIpv4Tcp() {
        val raw = ipv4Tcp(srcPort = SRC_PORT, dstPort = DST_PORT)
        val pkt = TunPacket.parse(raw)
        assertNotNull(pkt)
        assertEquals(IpProtocol.TCP, pkt.protocol)
        assertEquals(SRC_IP[0], pkt.srcIp[0])
        assertEquals(SRC_IP[1], pkt.srcIp[1])
        assertEquals(SRC_IP[2], pkt.srcIp[2])
        assertEquals(SRC_IP[3], pkt.srcIp[3])
        assertEquals(DST_IP[0], pkt.dstIp[0])
        assertEquals(DST_IP[1], pkt.dstIp[1])
        assertEquals(DST_IP[2], pkt.dstIp[2])
        assertEquals(DST_IP[3], pkt.dstIp[3])
        assertEquals(SRC_PORT, pkt.srcPort)
        assertEquals(DST_PORT, pkt.dstPort)
    }

    @Test
    fun parse_returnsNullWhenShorterThan20() {
        assertNull(TunPacket.parse(ByteArray(SHORT_PACKET_LEN)))
    }

    @Test
    fun parse_returnsNullForNonIpv4() {
        val raw = ipv4Tcp(srcPort = SRC_PORT, dstPort = DST_PORT)
        raw[0] = IPV6_VERSION_IHL
        assertNull(TunPacket.parse(raw))
    }

    @Test
    fun sessionTable_getOrCreate_sameFiveTuple() = runTest {
        val table = TunnelSessionTable(maxEntries = TEST_MAX_ENTRIES)
        val pkt = assertNotNull(TunPacket.parse(ipv4Tcp(srcPort = SRC_PORT, dstPort = DST_PORT)))
        val a = table.getOrCreate(pkt)
        val b = table.getOrCreate(pkt)
        assertEquals(a.id, b.id)
        assertEquals(1, table.size())
    }

    @Test
    fun sessionTable_evictsOldestWhenFull() = runTest {
        val table = TunnelSessionTable(maxEntries = TEST_MAX_ENTRIES)
        val first = assertNotNull(TunPacket.parse(ipv4Tcp(srcPort = SRC_PORT, dstPort = PORT_BASE)))
        val firstSession = table.getOrCreate(first)
        val firstId = firstSession.id
        for (i in 1 until TEST_MAX_ENTRIES) {
            val pkt = assertNotNull(TunPacket.parse(ipv4Tcp(srcPort = SRC_PORT, dstPort = PORT_BASE + i)))
            table.getOrCreate(pkt)
        }
        assertEquals(TEST_MAX_ENTRIES, table.size())
        val extra = assertNotNull(
            TunPacket.parse(ipv4Tcp(srcPort = SRC_PORT, dstPort = PORT_BASE + TEST_MAX_ENTRIES)),
        )
        val newest = table.getOrCreate(extra)
        assertEquals(TEST_MAX_ENTRIES, table.size())
        assertNull(table.get(firstId))
        assertNotNull(table.get(newest.id))
        assertNotEquals(firstId, newest.id)
    }

    companion object {
        private const val SRC_PORT: Int = 12345
        private const val DST_PORT: Int = 80
        private const val PORT_BASE: Int = 2000
        private const val TEST_MAX_ENTRIES: Int = 4
        private const val SHORT_PACKET_LEN: Int = 19
        private const val IPV4_IHL5: Byte = 0x45
        private const val IPV6_VERSION_IHL: Byte = 0x60
        private const val PROTO_TCP: Byte = 6
        private const val IP_HEADER_LEN: Int = 20
        private const val TCP_HEADER_LEN: Int = 20
        private const val TOTAL_LEN: Int = IP_HEADER_LEN + TCP_HEADER_LEN
        private val SRC_IP: ByteArray = byteArrayOf(192.toByte(), 168.toByte(), 1, 1)
        private val DST_IP: ByteArray = byteArrayOf(192.toByte(), 168.toByte(), 1, 2)

        private fun ipv4Tcp(srcPort: Int, dstPort: Int): ByteArray {
            val raw = ByteArray(TOTAL_LEN)
            raw[0] = IPV4_IHL5
            raw[2] = (TOTAL_LEN ushr 8).toByte()
            raw[3] = TOTAL_LEN.toByte()
            raw[8] = 64
            raw[9] = PROTO_TCP
            SRC_IP.copyInto(raw, 12)
            DST_IP.copyInto(raw, 16)
            raw[IP_HEADER_LEN] = (srcPort ushr 8).toByte()
            raw[IP_HEADER_LEN + 1] = srcPort.toByte()
            raw[IP_HEADER_LEN + 2] = (dstPort ushr 8).toByte()
            raw[IP_HEADER_LEN + 3] = dstPort.toByte()
            return raw
        }
    }
}
