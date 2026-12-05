package com.privacymesh.tunnel

import com.privacymesh.core.crypto.SphinxLayer
import com.privacymesh.core.routing.RoutingProfile

/**
 * Stateless tunnel settings shared by Android VpnService and desktop TUN/SOCKS5.
 */
data class TunnelConfig(
    val tunAddress: String = DEFAULT_TUN_ADDRESS,
    val tunMask: Int = DEFAULT_TUN_MASK,
    val tunMtu: Int = DEFAULT_TUN_MTU,
    val socks5Port: Int = DEFAULT_SOCKS5_PORT,
    val socks5Enabled: Boolean = DEFAULT_SOCKS5_ENABLED,
    val dnsServer: String = DEFAULT_DNS_SERVER,
    val profile: RoutingProfile = RoutingProfile.BALANCED,
) {
    /** Serialize to a `key=value` properties string, one entry per line. */
    fun toPropertiesString(): String = buildString {
        append(KEY_TUN_ADDRESS).append(KV_SEP).append(tunAddress).append('\n')
        append(KEY_TUN_MASK).append(KV_SEP).append(tunMask).append('\n')
        append(KEY_TUN_MTU).append(KV_SEP).append(tunMtu).append('\n')
        append(KEY_SOCKS5_PORT).append(KV_SEP).append(socks5Port).append('\n')
        append(KEY_SOCKS5_ENABLED).append(KV_SEP).append(socks5Enabled).append('\n')
        append(KEY_DNS_SERVER).append(KV_SEP).append(dnsServer).append('\n')
        append(KEY_PROFILE).append(KV_SEP).append(profile.name).append('\n')
    }

    companion object {
        const val DEFAULT_TUN_ADDRESS: String = "10.13.37.1"
        const val DEFAULT_TUN_MASK: Int = 24
        const val DEFAULT_TUN_MTU: Int = 1500
        /** Sphinx INNER_LEN (192) minus MeshTunnelFrame.HEADER_SIZE (6); dest MAC occupies the rest of INNER. */
        const val MAX_PRIVACY_MTU: Int = SphinxLayer.DEST_COVERED_LEN - MeshTunnelFrame.HEADER_SIZE
        const val DEFAULT_SOCKS5_PORT: Int = 1080
        const val DEFAULT_SOCKS5_ENABLED: Boolean = true
        const val DEFAULT_DNS_SERVER: String = "10.13.37.1"

        private const val KEY_TUN_ADDRESS: String = "tunAddress"
        private const val KEY_TUN_MASK: String = "tunMask"
        private const val KEY_TUN_MTU: String = "tunMtu"
        private const val KEY_SOCKS5_PORT: String = "socks5Port"
        private const val KEY_SOCKS5_ENABLED: String = "socks5Enabled"
        private const val KEY_DNS_SERVER: String = "dnsServer"
        private const val KEY_PROFILE: String = "profile"
        private const val KV_SEP: String = "="
        private const val COMMENT_PREFIX: Char = '#'

        /**
         * Parse a properties string produced by [toPropertiesString].
         * Unknown keys are ignored; missing keys keep defaults.
         */
        fun fromPropertiesString(s: String): TunnelConfig {
            var tunAddress = DEFAULT_TUN_ADDRESS
            var tunMask = DEFAULT_TUN_MASK
            var tunMtu = DEFAULT_TUN_MTU
            var socks5Port = DEFAULT_SOCKS5_PORT
            var socks5Enabled = DEFAULT_SOCKS5_ENABLED
            var dnsServer = DEFAULT_DNS_SERVER
            var profile = RoutingProfile.BALANCED
            s.lineSequence().forEach { line ->
                val trimmed = line.trim()
                if (trimmed.isEmpty() || trimmed.startsWith(COMMENT_PREFIX)) return@forEach
                val sep = trimmed.indexOf(KV_SEP)
                if (sep <= 0) return@forEach
                val key = trimmed.substring(0, sep).trim()
                val value = trimmed.substring(sep + 1).trim()
                when (key) {
                    KEY_TUN_ADDRESS -> tunAddress = value
                    KEY_TUN_MASK -> value.toIntOrNull()?.let { tunMask = it }
                    KEY_TUN_MTU -> value.toIntOrNull()?.let { tunMtu = it }
                    KEY_SOCKS5_PORT -> value.toIntOrNull()?.let { socks5Port = it }
                    KEY_SOCKS5_ENABLED -> socks5Enabled = value.toBooleanStrictOrNull() ?: socks5Enabled
                    KEY_DNS_SERVER -> dnsServer = value
                    KEY_PROFILE -> runCatching { RoutingProfile.valueOf(value) }.getOrNull()?.let { profile = it }
                }
            }
            return TunnelConfig(
                tunAddress = tunAddress,
                tunMask = tunMask,
                tunMtu = tunMtu,
                socks5Port = socks5Port,
                socks5Enabled = socks5Enabled,
                dnsServer = dnsServer,
                profile = profile,
            )
        }
    }
}
