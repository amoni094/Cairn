package com.privacymesh.tunnel

import com.privacymesh.core.network.BearerManager
import com.privacymesh.core.network.MeshLocalDelivery
import com.privacymesh.core.routing.PathSelector
import com.privacymesh.core.routing.RoutingProfile
import com.privacymesh.core.util.SecureLog
import kotlinx.coroutines.CoroutineScope

/**
 * Writes a datagram back onto the platform TUN file descriptor.
 */
fun interface TunWriter {
    /** Write [pkt] (raw IPv4 bytes) to the local TUN device. */
    suspend fun write(pkt: ByteArray)
}

/**
 * Compact mesh-layer frame: 2-byte magic (0xC0DE) + 4-byte session id
 * (big-endian, truncated from [Long] to [Int]) + 2-byte payload length + payload.
 *
 * Sphinx wrapping is the bearer layer's job; this frame is not onion-encrypted.
 * Magic demux bounds TUN ingest to packets that know the frame format.
 */
object MeshTunnelFrame {
    /** First two payload bytes; drop Sphinx exit payloads that do not match. */
    const val MAGIC: Int = 0xC0DE

    /** Wire size of the magic prefix. */
    const val MAGIC_BYTES: Int = 2

    /** Wire size of the session id. */
    const val SESSION_ID_BYTES: Int = 4

    /** Wire size of the payload length. */
    const val LENGTH_BYTES: Int = 2

    /** Combined header size (magic + session id + length). */
    const val HEADER_SIZE: Int = MAGIC_BYTES + SESSION_ID_BYTES + LENGTH_BYTES

    private const val BYTE_MASK: Int = 0xFF
    private const val SHIFT_24: Int = 24
    private const val SHIFT_16: Int = 16
    private const val SHIFT_8: Int = 8
    private const val MAX_PAYLOAD: Int = 0xFFFF
    private const val MAGIC_0: Byte = 0xC0.toByte()
    private const val MAGIC_1: Byte = 0xDE.toByte()
    private const val ID_OFFSET: Int = MAGIC_BYTES
    private const val LEN_OFFSET: Int = MAGIC_BYTES + SESSION_ID_BYTES

    /**
     * Encode [sessionId] and [payload] into a mesh tunnel frame.
     * Returns null when [payload] exceeds 65535 bytes.
     */
    fun encode(sessionId: Long, payload: ByteArray): ByteArray? {
        if (payload.size > MAX_PAYLOAD) return null
        val out = ByteArray(HEADER_SIZE + payload.size)
        out[0] = MAGIC_0
        out[1] = MAGIC_1
        val id = sessionId.toInt()
        out[ID_OFFSET] = (id ushr SHIFT_24).toByte()
        out[ID_OFFSET + 1] = (id ushr SHIFT_16).toByte()
        out[ID_OFFSET + 2] = (id ushr SHIFT_8).toByte()
        out[ID_OFFSET + 3] = id.toByte()
        val len = payload.size
        out[LEN_OFFSET] = (len ushr SHIFT_8).toByte()
        out[LEN_OFFSET + 1] = len.toByte()
        payload.copyInto(out, HEADER_SIZE)
        return out
    }

    /**
     * Decode a mesh tunnel frame. Returns null if the buffer is truncated
     * or the magic prefix is missing.
     */
    fun decode(raw: ByteArray): Decoded? {
        if (raw.size < HEADER_SIZE) return null
        if (raw[0] != MAGIC_0 || raw[1] != MAGIC_1) return null
        val id = (
            ((raw[ID_OFFSET].toInt() and BYTE_MASK) shl SHIFT_24) or
                ((raw[ID_OFFSET + 1].toInt() and BYTE_MASK) shl SHIFT_16) or
                ((raw[ID_OFFSET + 2].toInt() and BYTE_MASK) shl SHIFT_8) or
                (raw[ID_OFFSET + 3].toInt() and BYTE_MASK)
            ).toLong() and 0xFFFF_FFFFL
        val len = ((raw[LEN_OFFSET].toInt() and BYTE_MASK) shl SHIFT_8) or
            (raw[LEN_OFFSET + 1].toInt() and BYTE_MASK)
        if (raw.size < HEADER_SIZE + len) return null
        val payload = raw.copyOfRange(HEADER_SIZE, HEADER_SIZE + len)
        return Decoded(sessionId = id, payload = payload)
    }

    /** Result of [decode]. */
    data class Decoded(val sessionId: Long, val payload: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || this::class != other::class) return false
            other as Decoded
            if (sessionId != other.sessionId) return false
            if (!payload.contentEquals(other.payload)) return false
            return true
        }

        override fun hashCode(): Int {
            var result = sessionId.hashCode()
            result = 31 * result + payload.contentHashCode()
            return result
        }
    }
}

/**
 * Bridges TUN packets into the mesh and mesh frames back out to TUN.
 *
 * [bearerManager] and [pathSelector] are accepted so Android VpnService and
 * the JVM TUN adapter can inject the live `:core` instances. Frame send is
 * still via [onFrameReady]; bearers apply Sphinx wrapping themselves.
 */
class MeshTunnelEngine(
    private val scope: CoroutineScope,
    private val profile: RoutingProfile,
    private val bearerManager: BearerManager? = null,
    private val pathSelector: PathSelector? = null,
    private val sessions: TunnelSessionTable = TunnelSessionTable(),
) : MeshLocalDelivery {
    /** Platform callback that writes IPv4 bytes onto the TUN fd. */
    var tunWriter: TunWriter? = null

    /**
     * Called with a [MeshTunnelFrame] ready to send on a bearer.
     * The engine does not transmit itself.
     */
    var onFrameReady: (suspend (ByteArray) -> Unit)? = null

    /** Active routing profile this engine was constructed with. */
    val routingProfile: RoutingProfile get() = profile

    /** Injected bearer manager, if the platform supplied one. */
    val injectedBearerManager: BearerManager? get() = bearerManager

    /** Injected path selector, if the platform supplied one. */
    val injectedPathSelector: PathSelector? get() = pathSelector

    /** Coroutine scope supplied by the platform adapter. */
    val engineScope: CoroutineScope get() = scope

    /**
     * Ingest a raw IPv4 datagram from TUN: parse, NAT, wrap, emit [onFrameReady].
     * Invalid packets are dropped.
     */
    suspend fun ingestFromTun(raw: ByteArray) {
        val pkt = TunPacket.parse(raw) ?: return
        val session = sessions.getOrCreate(pkt)
        val frame = MeshTunnelFrame.encode(session.id, pkt.raw) ?: return
        onFrameReady?.invoke(frame)
    }

    /**
     * Ingest a mesh-layer frame and write the IPv4 payload to TUN.
     *
     * Session ids are allocated by the sender in [ingestFromTun]; the receiver
     * has no matching row. The session table is outbound NAT only — inbound
     * delivery writes the payload regardless. Truncated frames are dropped.
     * A null [tunWriter] (no active TUN) is a no-op.
     */
    override suspend fun ingestFromMesh(raw: ByteArray) {
        val decoded = MeshTunnelFrame.decode(raw) ?: return
        val ip = TunPacket.parse(decoded.payload)
        if (ip == null) {
            SecureLog.w(TAG, "ingestFromMesh: dropping non-IPv4 payload")
            return
        }
        tunWriter?.write(decoded.payload)
    }

    private companion object {
        const val TAG = "MeshTunnelEngine"
    }
}
