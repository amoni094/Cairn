package com.privacymesh.core.network

import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.SecureLog
import com.sun.jna.Library
import com.sun.jna.Native

/**
 * JNA boundary to librns (Reticulum-Go). Missing native library is a stub
 * success for start/announce so UI can boot; send() still fails closed.
 *
 * [isLowRam] is supplied by the platform (Android ActivityManager, JVM heap).
 */
class ReticulumBridge(
    private val isLowRam: Boolean = false,
    private val goMemLimitBytes: Long = DEFAULT_GOMEMLIMIT_BYTES,
) {
    interface RnsNative : Library {
        fun rns_init(): Int
        fun rns_set_gomemlimit(bytes: Long): Int
        fun rns_announce(): Int
        fun rns_send(dest: ByteArray, destLen: Int, payload: ByteArray, payloadLen: Int): Int
        fun rns_shutdown(): Int
    }

    @Volatile
    var loaded: Boolean = false
        private set

    private var native: RnsNative? = null

    private val sendRate = RateWindow()
    private val inboundRate = RateWindow()

    /** Inbound sphinx frames (librns callback or bearer demux). Silent no-op if unset. */
    @Volatile var onPacketReceived: ((ByteArray) -> Unit)? = null

    /** Inbound announce frames. Silent no-op if unset. */
    @Volatile var onAnnounceReceived: ((ByteArray) -> Unit)? = null

    fun dispatchPacket(raw: ByteArray) {
        if (!admitInbound()) return
        onPacketReceived?.invoke(SphinxLayer.unpadIncoming(raw))
    }

    fun dispatchAnnounce(raw: ByteArray) {
        if (!admitInbound()) return
        onAnnounceReceived?.invoke(raw)
    }

    fun start(): AppResult<Unit> {
        if (isLowRam) {
            SecureLog.w(TAG, "low-RAM: librns disabled, client-only stub")
            return AppResult.Success(Unit)
        }
        native = try {
            Native.load("rns", RnsNative::class.java)
        } catch (_: Throwable) {
            SecureLog.w(TAG, "librns not present; transport stubbed")
            null
        }
        val n = native ?: return AppResult.Success(Unit)
        if (n.rns_init() != 0) {
            return AppResult.Failure("librns init failed")
        }
        loaded = true
        n.rns_set_gomemlimit(goMemLimitBytes)
        SecureLog.d(TAG) { "GOMEMLIMIT applied" }
        return AppResult.Success(Unit)
    }

    fun send(dest: ByteArray, payload: ByteArray): AppResult<Unit> {
        if (!admitSend()) return AppResult.Failure("rate limited")
        val framed = SphinxLayer.padOutgoing(payload)
        if (dest.size > DEST_MAX || framed.size > PAYLOAD_MAX) {
            return AppResult.Failure("JNA length exceeds MTU")
        }
        val n = native ?: return AppResult.Failure("librns not loaded")
        val rc = n.rns_send(dest, dest.size, framed, framed.size)
        return if (rc == 0) AppResult.Success(Unit) else AppResult.Failure("rns_send failed")
    }

    fun announce(): AppResult<Unit> {
        val n = native ?: return AppResult.Success(Unit)
        return if (n.rns_announce() == 0) AppResult.Success(Unit) else AppResult.Failure("announce failed")
    }

    fun shutdown() {
        native?.rns_shutdown()
        loaded = false
        native = null
    }

    private fun admitSend(): Boolean = sendRate.admit()

    private fun admitInbound(): Boolean = inboundRate.admit()

    private class RateWindow {
        private val lock = Any()
        private var windowStartMs = 0L
        private var windowCount = 0

        fun admit(): Boolean {
            val now = System.currentTimeMillis()
            synchronized(lock) {
                if (now - windowStartMs >= RATE_WINDOW_MS) {
                    windowStartMs = now
                    windowCount = 0
                }
                windowCount += 1
                return windowCount <= RATE_MAX
            }
        }
    }

    companion object {
        private const val TAG = "ReticulumBridge"
        private const val DEST_MAX = 16
        private const val PAYLOAD_MAX = SphinxLayer.MAX_PADDED_FRAME
        private const val DEFAULT_GOMEMLIMIT_BYTES = 64L * 1024L * 1024L
        private const val RATE_WINDOW_MS = 1_000L
        private const val RATE_MAX = 64
    }
}
