package com.privacymesh.core.network

/**
 * Platform gate for LXMF-layer dummy partner traffic.
 * Android: charging + unmetered Wi-Fi/Ethernet. JVM: always allowed.
 */
expect class DummyPartnerGate {
    fun allowed(): Boolean
}
