package com.privacymesh.core.network

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Rfc1918AddressesTest {
    @Test
    fun `allows RFC1918 IPv4 and ULA IPv6`() {
        assertTrue(Rfc1918Addresses.isAllowed("10.0.0.1:7788"))
        assertTrue(Rfc1918Addresses.isAllowed("192.168.1.20:7788"))
        assertTrue(Rfc1918Addresses.isAllowed("172.16.0.1:7788"))
        assertTrue(Rfc1918Addresses.isAllowed("172.31.255.255:7788"))
        assertTrue(Rfc1918Addresses.isAllowed("[fd00::1]:7788"))
        assertTrue(Rfc1918Addresses.isAllowed("[fc00::abcd]:7788"))
    }

    @Test
    fun `rejects WAN cellular loopback and public IPv6`() {
        assertFalse(Rfc1918Addresses.isAllowed("1.2.3.4:5555"))
        assertFalse(Rfc1918Addresses.isAllowed("8.8.8.8:53"))
        assertFalse(Rfc1918Addresses.isAllowed("172.15.0.1:7788"))
        assertFalse(Rfc1918Addresses.isAllowed("172.32.0.1:7788"))
        assertFalse(Rfc1918Addresses.isAllowed("127.0.0.1:7788"))
        assertFalse(Rfc1918Addresses.isAllowed("[::1]:7788"))
        assertFalse(Rfc1918Addresses.isAllowed("[2001:db8::1]:7788"))
        assertFalse(Rfc1918Addresses.isAllowed("[fe80::1]:7788"))
    }

    @Test
    fun `filter strips mixed lists`() {
        val out = Rfc1918Addresses.filter(
            listOf("8.8.8.8:1", "10.1.2.3:7788", "[::1]:9", "[fd12::1]:7788"),
        )
        assertEquals(listOf("10.1.2.3:7788", "[fd12::1]:7788"), out)
    }
}
