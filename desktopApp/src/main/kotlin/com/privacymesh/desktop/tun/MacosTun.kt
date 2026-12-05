package com.privacymesh.desktop.tun

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Structure
import com.sun.jna.ptr.IntByReference

/**
 * macOS `utun` allocator.
 *
 * Sequence: `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` →
 * `ioctl(CTLIOCGINFO)` → `connect(sockaddr_ctl)` →
 * `getsockopt(UTUN_OPT_IFNAME)` for the kernel-assigned name.
 */
object MacosTun : PlatformTun() {

    /** Darwin libc syscalls used by the utun control-socket path. */
    interface LibC : Library {
        fun socket(domain: Int, type: Int, protocol: Int): Int
        fun ioctl(fd: Int, request: Long, vararg args: Any?): Int
        fun connect(sockfd: Int, addr: SockaddrCtl, addrlen: Int): Int
        fun getsockopt(fd: Int, level: Int, optname: Int, optval: Memory, optlen: IntByReference): Int
        fun close(fd: Int): Int
    }

    private val libc: LibC by lazy { Native.load("c", LibC::class.java) }

    override fun open(name: String, address: String, prefixLen: Int, mtu: Int): TunHandle {
        val fd = libc.socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)
        if (fd < 0) {
            println("MacosTun: socket(PF_SYSTEM) failed")
            return TunHandle(-1, "error")
        }
        val info = CtlInfo()
        UTUN_CONTROL_NAME.encodeToByteArray().copyInto(
            info.ctlName,
            endIndex = UTUN_CONTROL_NAME.length,
        )
        info.write()
        val infoRc = libc.ioctl(fd, CTLIOCGINFO, info)
        info.read()
        if (infoRc < 0 || info.ctlId == 0) {
            println("MacosTun: CTLIOCGINFO failed for $UTUN_CONTROL_NAME")
            libc.close(fd)
            return TunHandle(-1, "error")
        }
        val addr = SockaddrCtl()
        addr.scLen = SOCKADDR_CTL_LEN.toByte()
        addr.scFamily = AF_SYSTEM.toByte()
        addr.ssSysaddr = AF_SYS_CONTROL.toShort()
        addr.scId = info.ctlId
        addr.scUnit = parseUnit(name)
        addr.write()
        if (libc.connect(fd, addr, addr.size()) < 0) {
            println("MacosTun: connect(sockaddr_ctl) failed")
            libc.close(fd)
            return TunHandle(-1, "error")
        }
        val ifnameBuf = Memory(IFNAMSIZ.toLong())
        val len = IntByReference(IFNAMSIZ)
        val ifName = if (libc.getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifnameBuf, len) == 0) {
            ifnameBuf.getString(0)
        } else {
            name.ifBlank { "utun" }
        }
        println("MacosTun: opened $ifName (addr=$address/$prefixLen mtu=$mtu)")
        return TunHandle(fd, ifName)
    }

    override fun close(handle: TunHandle) {
        if (handle.fd >= 0) libc.close(handle.fd)
    }

    /**
     * `utunN` maps to `sc_unit = N + 1`. `0` lets the kernel pick the next slot.
     */
    private fun parseUnit(name: String): Int {
        val stripped = name.removePrefix("utun")
        val n = stripped.toIntOrNull() ?: return 0
        return n + 1
    }

    /**
     * `struct ctl_info` (`CTLIOCGINFO` payload, 100 bytes).
     */
    @Structure.FieldOrder("ctlId", "ctlName")
    class CtlInfo : Structure() {
        @JvmField var ctlId: Int = 0
        @JvmField var ctlName: ByteArray = ByteArray(MAX_KCTL_NAME)
    }

    /**
     * `struct sockaddr_ctl` used to `connect()` the utun control socket.
     */
    @Structure.FieldOrder("scLen", "scFamily", "ssSysaddr", "scId", "scUnit", "scReserved")
    class SockaddrCtl : Structure() {
        @JvmField var scLen: Byte = SOCKADDR_CTL_LEN.toByte()
        @JvmField var scFamily: Byte = AF_SYSTEM.toByte()
        @JvmField var ssSysaddr: Short = AF_SYS_CONTROL.toShort()
        @JvmField var scId: Int = 0
        @JvmField var scUnit: Int = 0
        @JvmField var scReserved: IntArray = IntArray(5)
    }

    private const val PF_SYSTEM = 32
    private const val AF_SYSTEM = 32
    private const val SOCK_DGRAM = 2
    private const val SYSPROTO_CONTROL = 2
    private const val AF_SYS_CONTROL = 2
    private const val UTUN_CONTROL_NAME = "com.apple.net.utun_control"
    private const val CTLIOCGINFO = 0xc0644e03L
    private const val UTUN_OPT_IFNAME = 2
    private const val MAX_KCTL_NAME = 96
    private const val IFNAMSIZ = 16
    private const val SOCKADDR_CTL_LEN = 32
}
