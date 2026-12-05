package com.privacymesh.desktop.tun

import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Coroutine read loop over a native TUN [TunHandle.fd].
 *
 * Uses POSIX [PosixLibC] `read` so the JVM never has to wrap the fd in a
 * `FileDescriptor`. [stop] only flips the run flag; the owner should
 * [PlatformTun.close] the handle to unblock a stuck `read`.
 *
 * @property handle open TUN descriptor
 * @property mtu maximum packet size (buffer length)
 */
class TunReadLoop(
    val handle: TunHandle,
    val mtu: Int = 1500,
) {
    private val running = AtomicBoolean(false)
    private var job: Job? = null

    /**
     * Start pumping packets on [scope]. Each datagram is copied and passed to
     * [onPacket]. No-op if the handle is invalid or the loop is already running.
     */
    suspend fun start(scope: CoroutineScope, onPacket: suspend (ByteArray) -> Unit) {
        if (handle.fd < 0) {
            println("TunReadLoop: invalid fd, not starting")
            return
        }
        if (!running.compareAndSet(false, true)) return
        job = scope.launch(Dispatchers.IO) {
            val buf = ByteArray(mtu.coerceAtLeast(64))
            while (running.get() && isActive) {
                val n = try {
                    PosixLibC.INSTANCE.read(handle.fd, buf, buf.size)
                } catch (_: Throwable) {
                    -1
                }
                if (n < 0) {
                    if (running.get()) println("TunReadLoop: read returned $n")
                    break
                }
                if (n == 0) continue
                val packet = buf.copyOf(n)
                onPacket(packet)
            }
            running.set(false)
        }
        job?.join()
    }

    /**
     * Request the loop to exit. Does not close [handle].
     */
    fun stop() {
        running.set(false)
        job?.cancel()
    }
}
