package com.privacymesh.core.routing

/**
 * Per-hop cipher override. Only suites present in this enum are allowed;
 * this prevents downgrade to weak algorithms via config.
 *
 * [DEFAULT] uses the profile's configured suite (ChaCha20-Poly1305 / ChaCha20 SPRP
 * for Phase 1). PathSelector never feeds this into [com.privacymesh.core.crypto.SphinxLayer]
 * in Phase 1 — Sphinx wrapping stays ChaCha20 SPRP regardless of config.
 */
enum class HopCipherSuite {
    DEFAULT,
    CHACHA20_SPHINX,
    AES256_GCM_SPHINX,
}
