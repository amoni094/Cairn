package com.cairn.core.network.bearers

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * MAX_FRAG_PAYLOAD = 100 bytes binary (200 hex chars per AT+SEND, under RYLR998 240-byte limit).
 * First frag: 16-byte dest + 84 payload bytes = 100 data bytes → frame = 105 bytes.
 * 448-byte payload: frag 0 takes 84, remaining 364 bytes → ceil(364/100) = 4 frags → 5 total.
 *   frag 0: 5 + 100 = 105 B  (16 dest + 84 payload)
 *   frag 1: 5 + 100 = 105 B
 *   frag 2: 5 + 100 = 105 B
 *   frag 3: 5 + 100 = 105 B
 *   frag 4: 5 +  64 =  69 B  (remaining 64 bytes: 364 - 3*100 = 64)
 */
class LoraFragmenterTest {

    private fun sample(): Pair<ByteArray, ByteArray> {
        val dest = ByteArray(16) { it.toByte() }
        val payload = ByteArray(448) { (it + 7).toByte() }
        return dest to payload
    }

    @Test
    fun fragmentProducesFiveFramesFor448BytePayload() {
        val (dest, payload) = sample()
        val frames = LoraFragmenter.fragment(dest, payload)
        // 5 fragments: frag 0 carries 16 dest + 84 payload; frags 1-3 carry 100; frag 4 carries 64
        assertEquals(5, frames.size)
        assertEquals(5 + 100, frames[0].size) // header + (16 dest + 84 payload bytes)
        assertEquals(5 + 100, frames[1].size)
        assertEquals(5 + 100, frames[2].size)
        assertEquals(5 + 100, frames[3].size)
        assertEquals(5 + 64,  frames[4].size)
        // flags
        assertEquals(0x01, frames[0][4].toInt() and 0xFF) // FLAG_DEST_PREPENDED
        assertEquals(0x00, frames[1][4].toInt() and 0xFF)
        assertEquals(0x00, frames[4][4].toInt() and 0xFF)
        // frag 0 content: dest in bytes 5..20, first 84 payload bytes in 21..104
        assertContentEquals(dest, frames[0].copyOfRange(5, 21))
        assertContentEquals(payload.copyOfRange(0, 84), frames[0].copyOfRange(21, 105))
        // frag 1: payload[84..184)
        assertContentEquals(payload.copyOfRange(84, 184), frames[1].copyOfRange(5, 105))
        // frag 4: payload[384..448)
        assertContentEquals(payload.copyOfRange(384, 448), frames[4].copyOfRange(5, 69))
    }

    @Test
    fun roundTripInOrder() {
        val (dest, payload) = sample()
        val frames = LoraFragmenter.fragment(dest, payload)
        for (i in 0 until frames.size - 1) {
            assertNull(LoraFragmenter.ingest(frames[i]), "frame $i should not complete yet")
        }
        val complete = LoraFragmenter.ingest(frames.last())
        assertNotNull(complete)
        assertContentEquals(dest, complete.first)
        assertContentEquals(payload, complete.second)
    }

    @Test
    fun roundTripReverseOrder() {
        val (dest, payload) = sample()
        val frames = LoraFragmenter.fragment(dest, payload)
        // Feed in reverse order; completion only on last ingested (frame 0)
        for (i in frames.indices.reversed()) {
            val result = LoraFragmenter.ingest(frames[i])
            if (i > 0) {
                assertNull(result, "frame $i (reverse) should not complete yet")
            } else {
                assertNotNull(result, "frame 0 (last in reverse) should complete reassembly")
                assertContentEquals(dest, result.first)
                assertContentEquals(payload, result.second)
            }
        }
    }

    @Test
    fun partialFourOfFiveReturnsNull() {
        val (dest, payload) = sample()
        val frames = LoraFragmenter.fragment(dest, payload)
        // Feed only 4 of 5 frames (omit frame 2); all should return null
        for (i in listOf(0, 1, 3, 4)) {
            assertNull(LoraFragmenter.ingest(frames[i]), "partial ingest (frame $i, missing 2) should be null")
        }
    }
}
