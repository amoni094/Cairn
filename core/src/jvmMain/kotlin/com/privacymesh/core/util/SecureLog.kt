package com.privacymesh.core.util

import org.slf4j.LoggerFactory

/**
 * JVM logger via SLF4J. Callers must not put keys, plaintext, or mesh IDs in
 * the message. This object does not attempt to redact — that is a caller duty.
 */
actual object SecureLog {
    private val logger = LoggerFactory.getLogger("PrivacyMesh")

    actual fun d(tag: String, message: () -> String) {
        if (logger.isDebugEnabled) {
            logger.debug("{} {}", tag, message())
        }
    }

    actual fun t(tag: String, message: () -> String) {
        if (logger.isTraceEnabled) {
            logger.trace("{} {}", tag, message())
        }
    }

    actual fun i(tag: String, message: () -> String) {
        if (logger.isInfoEnabled) {
            logger.info("{} {}", tag, message())
        }
    }

    actual fun w(tag: String, message: String) {
        logger.warn("{} {}", tag, message)
    }

    actual fun e(tag: String, message: String, error: Throwable?) {
        if (error != null) {
            logger.error("{} {}", tag, message, error)
        } else {
            logger.error("{} {}", tag, message)
        }
    }
}
