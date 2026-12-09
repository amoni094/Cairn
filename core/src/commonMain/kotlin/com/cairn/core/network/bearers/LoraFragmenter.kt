package com.cairn.core.network.bearers

import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random

/**
 * Fragments Sphinx-sized payloads (WIRE_LEN = 448) into LoRa on-air frames
 * (5-byte header + up to [MAX_FRAG_PAYLOAD] data bytes) and reassembles them.
 *
 * First fragment prepends the 16-byte destination so the receiver can deliver
 * without out-of-band state.
 *
 * AT-command modules (RYLR998, etc.) hex-encode the payload in AT+SEND, so
 * each binary byte costs 2 ASCII chars. The module's ASCII Data field cap is
 * 240 bytes, so the binary cap is 120 bytes. We use 100 bytes to leave
 * headroom for the AT command overhead, giving 100 binary bytes = 200 hex
 * chars per fragment. SPI path sends raw binary and also uses this constant.
 */
object LoraFragmenter {
    const val MAX_FRAG_PAYLOAD: Int = 100

    private const val HEADER_LEN: Int = 5
    private const val DEST_LEN: Int = 16
    private const val FLAG_DEST_PREPENDED: Int = 0x01
    private const val STALE_MS: Long = 10_000L

    private val pending = ConcurrentHashMap<Int, ReassemblyEntry>()

    fun fragment(destination: ByteArray, payload: ByteArray): List<ByteArray> {
        require(destination.size >= DEST_LEN) { "destination must be at least $DEST_LEN bytes" }
        val firstCap = MAX_FRAG_PAYLOAD - DEST_LEN
        val firstLen = minOf(payload.size, firstCap)
        val rest = payload.size - firstLen
        val extra = if (rest <= 0) 0 else (rest + MAX_FRAG_PAYLOAD - 1) / MAX_FRAG_PAYLOAD
        val total = 1 + extra
        val msgId = Random.nextInt(0, 65536)

        val frames = ArrayList<ByteArray>(total)
        val firstDataLen = DEST_LEN + firstLen
        val first = ByteArray(HEADER_LEN + firstDataLen)
        writeHeader(first, msgId, index = 0, total = total, flags = FLAG_DEST_PREPENDED)
        destination.copyInto(first, destinationOffset = HEADER_LEN, startIndex = 0, endIndex = DEST_LEN)
        if (firstLen > 0) {
            payload.copyInto(first, destinationOffset = HEADER_LEN + DEST_LEN, startIndex = 0, endIndex = firstLen)
        }
        frames.add(first)

        var offset = firstLen
        for (i in 1 until total) {
            val len = minOf(MAX_FRAG_PAYLOAD, payload.size - offset)
            val frame = ByteArray(HEADER_LEN + len)
            writeHeader(frame, msgId, index = i, total = total, flags = 0)
            if (len > 0) {
                payload.copyInto(frame, destinationOffset = HEADER_LEN, startIndex = offset, endIndex = offset + len)
            }
            frames.add(frame)
            offset += len
        }
        return frames
    }

    fun ingest(raw: ByteArray): Pair<ByteArray, ByteArray>? {
        if (raw.size < HEADER_LEN) return null
        val msgId = ((raw[0].toInt() and 0xFF) shl 8) or (raw[1].toInt() and 0xFF)
        val index = raw[2].toInt() and 0xFF
        val total = raw[3].toInt() and 0xFF
        val data = raw.copyOfRange(HEADER_LEN, raw.size)
        if (total == 0 || index >= total) return null

        val now = System.currentTimeMillis()
        val entry = pending.computeIfAbsent(msgId) {
            ReassemblyEntry(
                total = total,
                slots = arrayOfNulls(total),
                startMs = now,
            )
        }
        if (entry.total != total || entry.slots.size != total) return null

        synchronized(entry) {
            entry.slots[index] = data
        }

        pruneStale(now)

        synchronized(entry) {
            if (entry.slots.any { it == null }) return null
            val slot0 = entry.slots[0] ?: return null
            if (slot0.size < DEST_LEN) return null
            val destination = slot0.copyOfRange(0, DEST_LEN)
            val parts = ArrayList<ByteArray>(entry.total)
            parts.add(slot0.copyOfRange(DEST_LEN, slot0.size))
            for (i in 1 until entry.total) {
                parts.add(entry.slots[i] ?: return null)
            }
            entry.slots.fill(null)
            pending.remove(msgId, entry)
            val fullLen = parts.sumOf { it.size }
            val fullPayload = ByteArray(fullLen)
            var w = 0
            for (p in parts) {
                p.copyInto(fullPayload, destinationOffset = w)
                w += p.size
            }
            return Pair(destination, fullPayload)
        }
    }

    private fun pruneStale(now: Long) {
        pending.entries.removeIf { now - it.value.startMs > STALE_MS }
    }

    private fun writeHeader(frame: ByteArray, msgId: Int, index: Int, total: Int, flags: Int) {
        frame[0] = (msgId ushr 8).toByte()
        frame[1] = (msgId and 0xFF).toByte()
        frame[2] = index.toByte()
        frame[3] = total.toByte()
        frame[4] = flags.toByte()
    }
}

internal data class ReassemblyEntry(
    val total: Int,
    val slots: Array<ByteArray?>,
    val startMs: Long,
)
