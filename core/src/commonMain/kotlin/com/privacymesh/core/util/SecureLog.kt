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
    fun d(tag: String, message: () -> String)
    fun i(tag: String, message: () -> String)
    fun w(tag: String, message: String)
    fun e(tag: String, message: String, error: Throwable? = null)
}
