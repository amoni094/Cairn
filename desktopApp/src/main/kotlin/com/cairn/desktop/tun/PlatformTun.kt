package com.cairn.desktop.tun

import com.cairn.core.util.SecureLog
import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.Structure
import com.sun.jna.WString
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.LongByReference
import java.io.File
import java.net.InetAddress

/**
 * OS-specific TUN allocator for the JVM desktop app.
 *
 * This module is JVM-only, so platform variants are a sealed hierarchy rather
 * than Kotlin `expect`/`actual`.
 */
sealed class PlatformTun {

    /**
     * Allocate (or attach to) a TUN interface.
     *
     * @param name requested interface name (`cairn0`, `utun0`, …)
     * @param address IPv4 address to assign (best-effort; may require root)
     * @param prefixLen CIDR prefix for [address]
     * @param mtu interface MTU
     * @return a live handle, or [TunHandle.fd] of `-1` on failure
     */
    abstract fun open(name: String, address: String, prefixLen: Int, mtu: Int): TunHandle

    /**
     * Release [handle]'s file descriptor. Safe to call with a failed handle.
     */
    abstract fun close(handle: TunHandle)

    /** Best-effort MTU update after [open]. No-op on a failed handle. */
    open fun setMtu(handle: TunHandle, mtu: Int) {}

    companion object {
        fun forCurrentOs(): PlatformTun {
            val os = System.getProperty("os.name").orEmpty().lowercase()
            return when {
                os.contains("linux") -> LinuxTun
                os.contains("mac") || os.contains("darwin") -> MacosTun
                os.contains("win") -> WindowsTun
                else -> error("Unsupported OS for TUN: $os")
            }
        }
    }
}

/**
 * Native TUN descriptor plus the kernel-assigned interface name.
 *
 * @property fd OS file descriptor; `-1` means the open failed or is a stub
 * @property name interface name (`cairn0`, `utun3`, `stub`, `error`)
 */
data class TunHandle(val fd: Int, val name: String)

private fun ipv4PrefixToMask(prefixLen: Int): String {
    val bits = prefixLen.coerceIn(0, 32)
    val mask = if (bits == 0) 0 else -1 shl (32 - bits)
    return "${(mask ushr 24) and 0xff}.${(mask ushr 16) and 0xff}.${(mask ushr 8) and 0xff}.${mask and 0xff}"
}

/**
 * Linux `/dev/net/tun` allocator using JNA `ioctl(TUNSETIFF)`.
 */
object LinuxTun : PlatformTun() {

    /** libc bindings used to allocate and configure the TUN device. */
    interface LibC : Library {
        fun open(path: String, flags: Int): Int
        fun ioctl(fd: Int, request: Long, vararg args: Any?): Int
        fun close(fd: Int): Int
        fun socket(domain: Int, type: Int, protocol: Int): Int
    }

    private val libc: LibC by lazy { Native.load("c", LibC::class.java) }

    override fun open(name: String, address: String, prefixLen: Int, mtu: Int): TunHandle {
        val fd = libc.open(DEV_NET_TUN, O_RDWR)
        if (fd < 0) {
            SecureLog.d(TAG) { "open /dev/net/tun failed (need root and tun kernel module)" }
            return TunHandle(-1, "error")
        }
        val ifreq = IfReq()
        val rawName = name.encodeToByteArray()
        val n = minOf(rawName.size, IFNAMSIZ - 1)
        rawName.copyInto(ifreq.ifrName, endIndex = n)
        ifreq.setFlags((IFF_TUN or IFF_NO_PI).toShort())
        ifreq.write()
        val rc = libc.ioctl(fd, TUNSETIFF, ifreq)
        ifreq.read()
        if (rc < 0) {
            SecureLog.d(TAG) { "TUNSETIFF failed" }
            libc.close(fd)
            return TunHandle(-1, "error")
        }
        val assigned = ifreq.nameString().ifEmpty { name }
        configureIface(assigned, address, prefixLen, mtu)
        return TunHandle(fd, assigned)
    }

    override fun close(handle: TunHandle) {
        if (handle.fd >= 0) libc.close(handle.fd)
    }

    override fun setMtu(handle: TunHandle, mtu: Int) {
        if (handle.fd < 0) return
        runCatching {
            ProcessBuilder("ip", "link", "set", "dev", handle.name, "mtu", mtu.toString())
                .redirectErrorStream(true).start().waitFor()
        }.onFailure { SecureLog.d(TAG) { "ip link set mtu failed" } }
    }

    /**
     * Best-effort IPv4/MTU/UP via a datagram socket. Failures are logged;
     * the TUN fd remains usable so the caller can configure it out of band.
     */
    private fun configureIface(ifName: String, address: String, prefixLen: Int, mtu: Int) {
        val sock = libc.socket(AF_INET, SOCK_DGRAM, 0)
        if (sock < 0) {
            SecureLog.d(TAG) { "socket() for iface config failed" }
            return
        }
        try {
            runCatching { setAddress(sock, ifName, address) }
                .onFailure { SecureLog.d(TAG) { "SIOCSIFADDR failed" } }
            runCatching { setNetmask(sock, ifName, prefixLen) }
                .onFailure { SecureLog.d(TAG) { "SIOCSIFNETMASK failed" } }
            runCatching { setMtu(sock, ifName, mtu) }
                .onFailure { SecureLog.d(TAG) { "SIOCSIFMTU failed" } }
            runCatching { bringUp(sock, ifName) }
                .onFailure { SecureLog.d(TAG) { "SIOCSIFFLAGS failed" } }
        } finally {
            libc.close(sock)
        }
    }

    private fun setAddress(sock: Int, ifName: String, address: String) {
        val req = IfReq.named(ifName)
        req.setSockaddrIn(InetAddress.getByName(address).address)
        req.write()
        if (libc.ioctl(sock, SIOCSIFADDR, req) < 0) {
            SecureLog.d(TAG) { "SIOCSIFADDR ioctl returned error" }
        }
    }

    private fun setNetmask(sock: Int, ifName: String, prefixLen: Int) {
        val bits = prefixLen.coerceIn(0, 32)
        val mask = if (bits == 0) 0 else -1 shl (32 - bits)
        val bytes = byteArrayOf(
            ((mask ushr 24) and 0xff).toByte(),
            ((mask ushr 16) and 0xff).toByte(),
            ((mask ushr 8) and 0xff).toByte(),
            (mask and 0xff).toByte(),
        )
        val req = IfReq.named(ifName)
        req.setSockaddrIn(bytes)
        req.write()
        if (libc.ioctl(sock, SIOCSIFNETMASK, req) < 0) {
            SecureLog.d(TAG) { "SIOCSIFNETMASK ioctl returned error" }
        }
    }

    private fun setMtu(sock: Int, ifName: String, mtu: Int) {
        val req = IfReq.named(ifName)
        req.setIntValue(mtu)
        req.write()
        if (libc.ioctl(sock, SIOCSIFMTU, req) < 0) {
            SecureLog.d(TAG) { "SIOCSIFMTU ioctl returned error" }
        }
    }

    private fun bringUp(sock: Int, ifName: String) {
        val get = IfReq.named(ifName)
        get.write()
        libc.ioctl(sock, SIOCGIFFLAGS, get)
        get.read()
        val flags = (get.flags().toInt() and 0xffff) or IFF_UP or IFF_RUNNING
        val set = IfReq.named(ifName)
        set.setFlags(flags.toShort())
        set.write()
        if (libc.ioctl(sock, SIOCSIFFLAGS, set) < 0) {
            SecureLog.d(TAG) { "SIOCSIFFLAGS ioctl returned error" }
        }
    }

    /**
     * `struct ifreq` — 16-byte name plus 24-byte union (40 bytes on amd64).
     */
    @Structure.FieldOrder("ifrName", "ifrIfru")
    class IfReq : Structure() {
        @JvmField var ifrName: ByteArray = ByteArray(IFNAMSIZ)
        @JvmField var ifrIfru: ByteArray = ByteArray(IFRU_LEN)

        /** Null-terminated interface name currently in [ifrName]. */
        fun nameString(): String {
            val end = ifrName.indexOf(0).let { if (it < 0) ifrName.size else it }
            return ifrName.decodeToString(0, end)
        }

        /** `ifr_flags` as a host-endian short. */
        fun flags(): Short = readShort(0)

        /** Write `ifr_flags`. */
        fun setFlags(value: Short) {
            writeShort(0, value)
        }

        /** Write `ifr_mtu` / `ifr_ivalue`. */
        fun setIntValue(value: Int) {
            ifrIfru[0] = (value and 0xff).toByte()
            ifrIfru[1] = ((value ushr 8) and 0xff).toByte()
            ifrIfru[2] = ((value ushr 16) and 0xff).toByte()
            ifrIfru[3] = ((value ushr 24) and 0xff).toByte()
        }

        /** Fill the union with `sockaddr_in` for [ipv4] (network-order 4 bytes). */
        fun setSockaddrIn(ipv4: ByteArray) {
            writeShort(0, AF_INET.toShort())
            ifrIfru[2] = 0
            ifrIfru[3] = 0
            ipv4.copyInto(ifrIfru, destinationOffset = 4, endIndex = 4)
        }

        private fun readShort(offset: Int): Short {
            val lo = ifrIfru[offset].toInt() and 0xff
            val hi = ifrIfru[offset + 1].toInt() and 0xff
            return ((hi shl 8) or lo).toShort()
        }

        private fun writeShort(offset: Int, value: Short) {
            val v = value.toInt()
            ifrIfru[offset] = (v and 0xff).toByte()
            ifrIfru[offset + 1] = ((v ushr 8) and 0xff).toByte()
        }

        companion object {
            /** [IfReq] with [ifName] already copied into `ifr_name`. */
            fun named(ifName: String): IfReq {
                val req = IfReq()
                val raw = ifName.encodeToByteArray()
                raw.copyInto(req.ifrName, endIndex = minOf(raw.size, IFNAMSIZ - 1))
                return req
            }
        }
    }

    private const val DEV_NET_TUN = "/dev/net/tun"
    private const val TUNSETIFF = 0x400454caL
    private const val IFF_TUN = 0x0001
    private const val IFF_NO_PI = 0x1000
    private const val IFF_UP = 0x1
    private const val IFF_RUNNING = 0x40
    private const val IFNAMSIZ = 16
    private const val IFRU_LEN = 24
    private const val O_RDWR = 2
    private const val AF_INET = 2
    private const val SOCK_DGRAM = 2
    private const val SIOCSIFADDR = 0x8916L
    private const val SIOCSIFNETMASK = 0x891cL
    private const val SIOCSIFMTU = 0x8922L
    private const val SIOCSIFFLAGS = 0x8914L
    private const val SIOCGIFFLAGS = 0x8913L
    private const val TAG = "LinuxTun"
}

/**
 * POSIX `read`/`write` on a raw fd. JNA [Native.read]/[Native.write] operate on
 * [com.sun.jna.Pointer] buffers, not file descriptors.
 */
internal object PosixLibC {
    interface Lib : Library {
        fun read(fd: Int, buf: ByteArray, count: Int): Int
        fun write(fd: Int, buf: ByteArray, count: Int): Int
        fun open(path: String, flags: Int): Int
        fun close(fd: Int): Int
    }

    val INSTANCE: Lib by lazy { Native.load("c", Lib::class.java) }
}

/**
 * macOS `/dev/utunN` allocator. Tries `utun0`–`utun9` via POSIX `open`, then
 * assigns address/MTU with `ifconfig` (best-effort; needs root or entitlement).
 */
object MacosTun : PlatformTun() {
    private const val TAG = "MacosTun"

    override fun open(name: String, address: String, prefixLen: Int, mtu: Int): TunHandle {
        var fd = -1
        var tunName = "error"
        for (i in 0..9) {
            val f = PosixLibC.INSTANCE.open("/dev/utun$i", 2)
            if (f >= 0) {
                fd = f
                tunName = "utun$i"
                break
            }
        }
        if (fd < 0) {
            SecureLog.d(TAG) { "could not open any /dev/utunN (need root or network entitlement)" }
            return TunHandle(-1, "error")
        }
        configureIface(tunName, address, prefixLen, mtu)
        return TunHandle(fd, tunName)
    }

    override fun close(handle: TunHandle) {
        if (handle.fd >= 0) PosixLibC.INSTANCE.close(handle.fd)
    }

    override fun setMtu(handle: TunHandle, mtu: Int) {
        if (handle.fd < 0) return
        runCatching {
            ProcessBuilder("ifconfig", handle.name, "mtu", mtu.toString())
                .redirectErrorStream(true).start().waitFor()
        }.onFailure { SecureLog.d(TAG) { "ifconfig mtu failed" } }
    }

    private fun configureIface(ifName: String, address: String, prefixLen: Int, mtu: Int) {
        val mask = ipv4PrefixToMask(prefixLen)
        runCatching {
            ProcessBuilder("ifconfig", ifName, address, address, "netmask", mask,
                "mtu", mtu.toString(), "up")
                .redirectErrorStream(true).start().waitFor()
        }.onFailure { SecureLog.d(TAG) { "ifconfig failed" } }
    }
}

/**
 * Windows TUN backend via Wintun (`wintun.dll`) loaded with JNA.
 *
 * `wintun.dll` is MIT-licensed from https://www.wintun.net/. Load only from
 * `compose.application.resources.dir`. Missing DLL or missing property throws;
 * PATH / user.dir / classpath extraction are not searched.
 * [open] returns [TunHandle.fd] of `-1` if adapter/session setup fails.
 * [TunHandle.fd] is a [SessionRegistry] index, not a Win32 HANDLE.
 */
object WindowsTun : PlatformTun() {
    private const val TAG = "WindowsTun"

    /** JNA mapping of the Wintun userspace API in `wintun.dll`. */
    interface WintunLib : Library {
        fun WintunCreateAdapter(name: WString, tunnelType: WString, requestedGUID: Pointer?): Pointer?
        fun WintunOpenAdapter(name: WString): Pointer?
        fun WintunCloseAdapter(adapter: Pointer)
        fun WintunDeleteDriver(): Boolean
        fun WintunStartSession(adapter: Pointer, capacity: Int): Pointer?
        fun WintunEndSession(session: Pointer)
        fun WintunGetAdapterLuid(adapter: Pointer, luid: LongByReference)
        fun WintunReceivePacket(session: Pointer, packetSize: IntByReference): Pointer?
        fun WintunReleaseReceivePacket(session: Pointer, packet: Pointer)
        fun WintunAllocateSendPacket(session: Pointer, packetSize: Int): Pointer?
        fun WintunSendPacket(session: Pointer, packet: Pointer)
        fun WintunGetReadWaitEvent(session: Pointer): Pointer?
    }

    private const val WINTUN_MIN_RING_CAPACITY = 0x20000   // 128 KiB
    private const val WINTUN_MAX_RING_CAPACITY = 0x4000000 // 64 MiB
    private const val DEFAULT_RING_CAPACITY = 0x400000     // 4 MiB
    private const val TUNNEL_TYPE = "Cairn"

    @Volatile private var lib: WintunLib? = null

    private fun resolveWintunPath(): String {
        val resourcesDir = System.getProperty("compose.application.resources.dir")
            ?: error("wintun.dll must be loaded from compose.application.resources.dir")
        val dll = File(resourcesDir, "wintun.dll")
        if (!dll.isFile || dll.length() == 0L) {
            error("wintun.dll not found in compose resources dir: $resourcesDir")
        }
        return dll.absolutePath
    }

    private fun loadLib(): WintunLib {
        lib?.let { return it }
        val path = resolveWintunPath()
        return Native.load(path, WintunLib::class.java).also { lib = it }
    }

    override fun open(name: String, address: String, prefixLen: Int, mtu: Int): TunHandle {
        val wintun = loadLib()
        // Try to open existing adapter first (idempotent), then create
        val wName = WString(name)
        val adapter = wintun.WintunOpenAdapter(wName)
            ?: wintun.WintunCreateAdapter(wName, WString(TUNNEL_TYPE), null)
            ?: run {
                SecureLog.d(TAG) { "failed to create or open adapter" }
                return TunHandle(-1, "error")
            }
        val capacity = DEFAULT_RING_CAPACITY.coerceIn(WINTUN_MIN_RING_CAPACITY, WINTUN_MAX_RING_CAPACITY)
        val session = wintun.WintunStartSession(adapter, capacity)
            ?: run {
                SecureLog.d(TAG) { "WintunStartSession failed" }
                wintun.WintunCloseAdapter(adapter)
                return TunHandle(-1, "error")
            }
        configureAddress(name, address, prefixLen, mtu)
        val idx = SessionRegistry.register(adapter, session, wintun)
        return TunHandle(idx, name)
    }

    override fun close(handle: TunHandle) {
        SessionRegistry.release(handle.fd)
    }

    override fun setMtu(handle: TunHandle, mtu: Int) {
        if (handle.fd < 0) return
        runCatching {
            ProcessBuilder(
                "netsh", "interface", "ipv4", "set", "subinterface",
                handle.name, "mtu=$mtu", "store=persistent",
            ).redirectErrorStream(true).start().waitFor()
        }.onFailure { SecureLog.d(TAG) { "netsh MTU config failed" } }
    }

    /**
     * Read one raw IP packet from the Wintun session.
     *
     * Returns `null` when the handle is unknown or no packet is currently
     * queued ([WintunLib.WintunReceivePacket] is non-blocking).
     */
    fun readPacket(handle: TunHandle): ByteArray? {
        val entry = SessionRegistry.get(handle.fd) ?: return null
        val sizeRef = IntByReference()
        val ptr = entry.wintun.WintunReceivePacket(entry.session, sizeRef) ?: return null
        val size = sizeRef.value
        val bytes = ptr.getByteArray(0, size)
        entry.wintun.WintunReleaseReceivePacket(entry.session, ptr)
        return bytes
    }

    /**
     * Write one raw IP packet into the Wintun session.
     *
     * @return `false` if the handle is unknown or the send ring is full
     */
    fun writePacket(handle: TunHandle, packet: ByteArray): Boolean {
        val entry = SessionRegistry.get(handle.fd) ?: return false
        val ptr = entry.wintun.WintunAllocateSendPacket(entry.session, packet.size) ?: return false
        ptr.write(0, packet, 0, packet.size)
        entry.wintun.WintunSendPacket(entry.session, ptr)
        return true
    }

    private fun configureAddress(name: String, address: String, prefixLen: Int, mtu: Int) {
        // netsh interface ip set address — requires admin. Best-effort.
        runCatching {
            ProcessBuilder("netsh", "interface", "ip", "set", "address",
                "name=$name", "static", address, ipv4PrefixToMask(prefixLen))
                .redirectErrorStream(true)
                .start()
                .waitFor()
        }.onFailure { SecureLog.d(TAG) { "netsh address config failed" } }
        runCatching {
            ProcessBuilder("netsh", "interface", "ipv4", "set", "subinterface",
                name, "mtu=$mtu", "store=persistent")
                .redirectErrorStream(true)
                .start()
                .waitFor()
        }.onFailure { SecureLog.d(TAG) { "netsh MTU config failed" } }
    }
}

/**
 * Thread-safe registry mapping int handles to live Wintun sessions.
 *
 * [TunHandle.fd] on Windows is an index into this map rather than a kernel fd.
 */
private object SessionRegistry {
    data class Entry(
        val adapter: Pointer,
        val session: Pointer,
        val wintun: WindowsTun.WintunLib,
    )

    private val map = java.util.concurrent.ConcurrentHashMap<Int, Entry>()
    private val counter = java.util.concurrent.atomic.AtomicInteger(0)

    fun register(adapter: Pointer, session: Pointer, wintun: WindowsTun.WintunLib): Int {
        val id = counter.incrementAndGet()
        map[id] = Entry(adapter, session, wintun)
        return id
    }

    fun get(id: Int): Entry? = map[id]

    fun release(id: Int) {
        map.remove(id)?.let { entry ->
            runCatching { entry.wintun.WintunEndSession(entry.session) }
            runCatching { entry.wintun.WintunCloseAdapter(entry.adapter) }
        }
    }
}
