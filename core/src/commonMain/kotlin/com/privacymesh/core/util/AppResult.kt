package com.privacymesh.core.util

/**
 * Expected-failure result. Do not put key material or mesh IDs in [Failure.message].
 * [Failure.cause] is for diagnostics only and must not be shown in the UI.
 */
sealed class AppResult<out T> {
    data class Success<T>(val value: T) : AppResult<T>()
    data class Failure(val message: String, val cause: Throwable? = null) : AppResult<Nothing>()

    /** Map success through [transform]; failures pass through unchanged. */
    inline fun <R> map(transform: (T) -> R): AppResult<R> = when (this) {
        is Success -> Success(transform(value))
        is Failure -> this
    }

    /** Chain a fallible [transform]; failures pass through unchanged. */
    inline fun <R> flatMap(transform: (T) -> AppResult<R>): AppResult<R> = when (this) {
        is Success -> transform(value)
        is Failure -> this
    }

    /** Success value, or null on failure. */
    fun getOrNull(): T? = (this as? Success)?.value
}
