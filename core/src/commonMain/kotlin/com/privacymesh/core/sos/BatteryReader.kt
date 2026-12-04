package com.privacymesh.core.sos

/**
 * Platform battery percent 0-100. Android reads BatteryManager;
 * JVM reports 100 so SOS gating is never blocked by a missing battery API.
 */
fun interface BatteryReader {
    fun percent(): Int
}
