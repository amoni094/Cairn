package com.privacymesh.core.network

/** High-level mesh connectivity for the status bar. */
enum class ConnectionState {
    /** Scanning; no RF bearer is up. */
    SEARCHING,

    /** At least one RF bearer is up. */
    CONNECTED,

    /** No bearers are up. */
    OFFLINE,

    /**
     * Reserved for UI when internet overlay is down but mesh still carries
     * traffic. [BearerManager.refresh] does not emit this yet.
     */
    MESH_FALLBACK,
}
