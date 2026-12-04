package com.privacymesh.core.network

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
        if (dest.size > DEST_MAX || payload.size > PAYLOAD_MAX) {
            return AppResult.Failure("JNA length exceeds MTU")
        }
        val n = native ?: return AppResult.Failure("librns not loaded")
        val rc = n.rns_send(dest, dest.size, payload, payload.size)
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

    companion object {
        private const val TAG = "ReticulumBridge"
        private const val DEST_MAX = 16
        private const val PAYLOAD_MAX = 512
        private const val DEFAULT_GOMEMLIMIT_BYTES = 64L * 1024L * 1024L
    }
}
