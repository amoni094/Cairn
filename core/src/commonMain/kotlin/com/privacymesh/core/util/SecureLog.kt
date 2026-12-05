package com.privacymesh.core.util

/**
 * Platform logging that must never print key material, plaintext, or peer mesh IDs.
 *
 * Android uses android.util.Log gated by debug flags. JVM uses SLF4J.
 * Implementations must not evaluate message lambdas in release/info-off builds
 * in a way that interpolates identifiers — callers still must not put secrets
 * in the lambda.
 */
expect object SecureLog {
    /** Debug; implementations must not evaluate [message] when debug logging is off. */
    fun d(tag: String, message: () -> String)
    /** Trace; implementations must not evaluate [message] when trace logging is off. */
    fun t(tag: String, message: () -> String)
    /** Info; implementations must not evaluate [message] when info logging is off. */
    fun i(tag: String, message: () -> String)
    /** Warning. [message] must not contain secrets or mesh IDs. */
    fun w(tag: String, message: String)
    /** Error. [message] must not contain secrets or mesh IDs. */
    fun e(tag: String, message: String, error: Throwable? = null)
}
