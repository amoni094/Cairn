package com.privacymesh.tunnel

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * NAT mapping for one 5-tuple observed on the TUN device or SOCKS5 CONNECT.
 */
data class TunnelSession(
    val id: Long,
    val protocol: IpProtocol,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val createdAt: Long,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false
        other as TunnelSession
        if (id != other.id) return false
        if (protocol != other.protocol) return false
        if (!srcIp.contentEquals(other.srcIp)) return false
        if (!dstIp.contentEquals(other.dstIp)) return false
        if (srcPort != other.srcPort) return false
        if (dstPort != other.dstPort) return false
        if (createdAt != other.createdAt) return false
        return true
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + protocol.hashCode()
        result = 31 * result + srcIp.contentHashCode()
        result = 31 * result + dstIp.contentHashCode()
        result = 31 * result + srcPort
        result = 31 * result + dstPort
        result = 31 * result + createdAt.hashCode()
        return result
    }
}

/**
 * Thread-safe session NAT table.
 *
 * Uses a [Mutex]-protected [LinkedHashMap] (insertion order) because
 * `ConcurrentHashMap` is JVM-only. When [maxEntries] is reached, the oldest
 * entry is evicted before a new session is inserted.
 *
 * Construct with a small [maxEntries] in tests (e.g. 4). Production uses
 * [DEFAULT_MAX_ENTRIES].
 */
class TunnelSessionTable(
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
) {
    private val mutex = Mutex()
    private val byTuple = LinkedHashMap<TupleKey, TunnelSession>()
    private val byId = HashMap<Long, TunnelSession>()
    private var nextId: Long = FIRST_SESSION_ID

    /**
     * Return the existing session for [pkt]'s 5-tuple, or allocate a new one.
     */
    suspend fun getOrCreate(pkt: TunPacket): TunnelSession = mutex.withLock {
        val key = TupleKey.from(pkt)
        byTuple[key]?.let { return it }
        if (byTuple.size >= maxEntries) {
            evictOldestLocked()
        }
        val id = allocateIdLocked()
        val session = TunnelSession(
            id = id,
            protocol = pkt.protocol,
            srcIp = pkt.srcIp.copyOf(),
            dstIp = pkt.dstIp.copyOf(),
            srcPort = pkt.srcPort,
            dstPort = pkt.dstPort,
            createdAt = epochMillis(),
        )
        byTuple[key] = session
        byId[id] = session
        session
    }

    /** Remove the session with [id], if present. */
    suspend fun remove(id: Long) {
        mutex.withLock {
            val session = byId.remove(id) ?: return@withLock
            byTuple.remove(TupleKey.from(session))
        }
    }

    /** Look up a session by NAT id. */
    suspend fun get(id: Long): TunnelSession? = mutex.withLock { byId[id] }

    /** Number of live sessions. */
    suspend fun size(): Int = mutex.withLock { byTuple.size }

    private fun evictOldestLocked() {
        val oldest = byTuple.entries.firstOrNull() ?: return
        byTuple.remove(oldest.key)
        byId.remove(oldest.value.id)
    }

    private fun allocateIdLocked(): Long {
        val id = nextId
        nextId = if (nextId >= MAX_SESSION_ID) FIRST_SESSION_ID else nextId + 1L
        if (byId.containsKey(id)) {
            evictOldestLocked()
            byId.remove(id)
        }
        return id
    }

    private data class TupleKey(
        val protocol: IpProtocol,
        val srcIp: List<Byte>,
        val dstIp: List<Byte>,
        val srcPort: Int,
        val dstPort: Int,
    ) {
        companion object {
            fun from(pkt: TunPacket): TupleKey = TupleKey(
                protocol = pkt.protocol,
                srcIp = pkt.srcIp.toList(),
                dstIp = pkt.dstIp.toList(),
                srcPort = pkt.srcPort,
                dstPort = pkt.dstPort,
            )

            fun from(session: TunnelSession): TupleKey = TupleKey(
                protocol = session.protocol,
                srcIp = session.srcIp.toList(),
                dstIp = session.dstIp.toList(),
                srcPort = session.srcPort,
                dstPort = session.dstPort,
            )
        }
    }

    companion object {
        /** Default NAT table capacity. */
        const val DEFAULT_MAX_ENTRIES: Int = 4096

        private const val FIRST_SESSION_ID: Long = 1L

        /** Session ids are truncated to 32 bits on the wire. */
        private const val MAX_SESSION_ID: Long = 0xFFFF_FFFFL
    }
}
