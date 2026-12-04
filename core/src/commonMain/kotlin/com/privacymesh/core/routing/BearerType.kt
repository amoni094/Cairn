package com.privacymesh.core.routing

/**
 * Physical/link bearer. Compellability is legal-step cost, not "ownership".
 * 0.0 = best (no operator to serve), 1.0 = worst (telco TOLA target).
 */
enum class BearerType(val displayName: String, val compellability: Double) {
    BLE("BLE", 0.0),
    LORA("LoRa", 0.1),
    WIFI_DIRECT("Wi-Fi Direct", 0.2),
    WIFI_LAN("Wi-Fi LAN", 0.3),
    TOR_NON_AU("Tor (non-AU)", 0.5),
    TOR_AU("Tor (AU guard/exit)", 0.8),
    INTERNET_TCP("Internet TCP", 0.9),
    CELLULAR("Cellular", 1.0),
    ;

    val isRf: Boolean
        get() = this == BLE || this == LORA || this == WIFI_DIRECT || this == WIFI_LAN

    val isInternetOnly: Boolean
        get() = this == TOR_NON_AU || this == TOR_AU || this == INTERNET_TCP || this == CELLULAR
}
