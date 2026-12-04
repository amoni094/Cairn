package com.privacymesh.core.sos

/**
 * Opens the platform dialer to 000. Desktop always returns false —
 * SOS is Android-only. Does not place the call.
 */
fun interface EmergencyDialer {
    fun openTripleZero(): Boolean
}
