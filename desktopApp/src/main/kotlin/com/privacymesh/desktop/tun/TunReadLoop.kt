package com.privacymesh.desktop.tun

import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Coroutine read loop over a native TUN [TunHandle].
 *
 * Linux/macOS: POSIX [PosixLibC] `read` on [TunHandle.fd] so the JVM never
 * wraps the fd in a `FileDescriptor`. Windows: [WindowsTun.readPacket] via
 * the Wintun session registry. [stop] only flips the run flag; the owner
 * should [PlatformTun.close] the handle to unblock a stuck POSIX `read`.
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
            if (isWindows()) {
                while (running.get() && isActive) {
                    val packet = try {
                        WindowsTun.readPacket(handle)
                    } catch (_: Throwable) {
                        null
                    }
                    if (packet == null) {
                        delay(WINDOWS_IDLE_DELAY_MS)
                        continue
                    }
                    onPacket(packet)
                }
            } else {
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

    private companion object {
        const val WINDOWS_IDLE_DELAY_MS = 1L

        fun isWindows(): Boolean {
            val os = System.getProperty("os.name").orEmpty().lowercase()
            return os.contains("win")
        }
    }
}
