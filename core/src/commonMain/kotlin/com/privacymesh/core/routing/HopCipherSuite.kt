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
    /** Profile default (Phase 1: ChaCha20 SPRP; not applied to SphinxLayer). */
    DEFAULT,
    /** Explicit ChaCha20 Sphinx suite label; Phase 1 wrapping still ChaCha20 SPRP. */
    CHACHA20_SPHINX,
    /** Explicit AES-256-GCM Sphinx suite label; Phase 1 wrapping still ChaCha20 SPRP. */
    AES256_GCM_SPHINX,
}
