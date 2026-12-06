package com.cairn.core.network

import kotlin.test.Test
import kotlin.test.assertEquals

class RendezvousClientParseTest {
    @Test
    fun `parsePeerListJson reads posted peers`() {
        val json =
            """{"peers":[{"meshId":"aabb","addresses":["1.2.3.4:5555","[::1]:5555"],"ts":42}]}"""
        val peers = parsePeerListJson(json)
        assertEquals(1, peers.size)
        assertEquals("aabb", peers[0].meshId)
        assertEquals(listOf("1.2.3.4:5555", "[::1]:5555"), peers[0].addresses)
        assertEquals(42L, peers[0].ts)
    }

    @Test
    fun `parseTokenJson reads register response`() {
        assertEquals("deadbeef", parseTokenJson("""{"token":"deadbeef"}"""))
    }

    @Test
    fun `registerJson includes signPk and sig`() {
        val body = registerJson("aabb", listOf("1.2.3.4:5555"), 99L, "aa", "bb")
        assertEquals(
            """{"meshId":"aabb","addresses":["1.2.3.4:5555"],"ts":99,"signPk":"aa","sig":"bb"}""",
            body,
        )
    }
}
