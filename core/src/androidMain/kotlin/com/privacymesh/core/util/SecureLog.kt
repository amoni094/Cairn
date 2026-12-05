package com.privacymesh.core.util

import android.util.Log

/**
 * Android logger. Debug/info gated by Log.isLoggable so release logd can drop them.
 * Never pass keys, plaintext, or mesh IDs in [message].
 */
actual object SecureLog {
    actual fun d(tag: String, message: () -> String) {
        if (Log.isLoggable(tag, Log.DEBUG)) {
            Log.d(tag, message())
        }
    }

    actual fun t(tag: String, message: () -> String) {
        if (Log.isLoggable(tag, Log.VERBOSE)) {
            Log.v(tag, message())
        }
    }

    actual fun i(tag: String, message: () -> String) {
        if (Log.isLoggable(tag, Log.INFO)) {
            Log.i(tag, message())
        }
    }

    actual fun w(tag: String, message: String) {
        Log.w(tag, message)
    }

    actual fun e(tag: String, message: String, error: Throwable?) {
        Log.e(tag, message, error)
    }
}
