package com.privacymesh.core.network

/**
 * LAN / loopback / link-local detection for Tor bypass.
 * Broader than [Rfc1918Addresses] (rendezvous posting): includes 127/8, ::1, 169.254/16.
 */
object WanAddress {
    fun isLanOrLoopback(host: String): Boolean {
        val h = normalizeHost(host) ?: return false
        return if (':' in h) isLocalV6(h) else isLanOrLoopbackV4(h)
    }

    fun isInternet(host: String): Boolean = !isLanOrLoopback(host)

    internal fun normalizeHost(raw: String): String? {
        var s = raw.trim()
        if (s.isEmpty()) return null
        if (s.startsWith("[")) {
            val end = s.indexOf(']')
            if (end <= 1) return null
            s = s.substring(1, end)
        } else {
            val firstColon = s.indexOf(':')
            val lastColon = s.lastIndexOf(':')
            if (firstColon >= 0 && firstColon == lastColon) {
                s = s.substring(0, firstColon)
            }
        }
        val pct = s.indexOf('%')
        if (pct >= 0) s = s.substring(0, pct)
        return s.lowercase()
    }

    private fun isLanOrLoopbackV4(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        val o = IntArray(4)
        for (i in 0..3) {
            val n = parts[i].toIntOrNull() ?: return false
            if (n !in 0..255) return false
            o[i] = n
        }
        return when {
            o[0] == 10 -> true
            o[0] == 127 -> true
            o[0] == 192 && o[1] == 168 -> true
            o[0] == 172 && o[1] in 16..31 -> true
            o[0] == 169 && o[1] == 254 -> true
            else -> false
        }
    }

    private fun isLocalV6(host: String): Boolean {
        if (host == "::1") return true
        val first = firstHextet(host) ?: return false
        if (first == 0 && host.startsWith("::1")) return true
        // fc00::/7 unique local
        if (first and 0xfe00 == 0xfc00) return true
        return false
    }

    private fun firstHextet(host: String): Int? {
        val h = host.lowercase()
        if (h.startsWith("::")) return 0
        val hextet = h.substringBefore(':')
        if (hextet.isEmpty()) return 0
        return hextet.toIntOrNull(16)
    }
}
