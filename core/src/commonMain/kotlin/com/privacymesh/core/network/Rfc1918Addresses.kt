package com.privacymesh.core.network

/**
 * Listen-address filter for rendezvous: RFC1918 IPv4 and IPv6 ULA (fc00::/7) only.
 * WAN/cellular addresses must never be posted to the rendezvous server.
 */
object Rfc1918Addresses {
    fun filter(addresses: List<String>): List<String> = addresses.filter { isAllowed(it) }

    fun isAllowed(listen: String): Boolean {
        val host = hostOf(listen) ?: return false
        return if (':' in host) isUniqueLocalV6(host) else isRfc1918V4(host)
    }

    internal fun hostOf(listen: String): String? {
        val s = listen.trim()
        if (s.isEmpty()) return null
        if (s.startsWith("[")) {
            val end = s.indexOf(']')
            if (end <= 1) return null
            return s.substring(1, end)
        }
        val firstColon = s.indexOf(':')
        val lastColon = s.lastIndexOf(':')
        if (firstColon >= 0 && firstColon != lastColon) {
            return s
        }
        return if (lastColon >= 0) s.substring(0, lastColon) else s
    }

    internal fun isRfc1918V4(host: String): Boolean {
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
            o[0] == 192 && o[1] == 168 -> true
            o[0] == 172 && o[1] in 16..31 -> true
            else -> false
        }
    }

    internal fun isUniqueLocalV6(host: String): Boolean {
        val first = firstHextet(host) ?: return false
        return first and 0xfe00 == 0xfc00
    }

    private fun firstHextet(host: String): Int? {
        val h = host.lowercase().substringBefore('%')
        if (h.startsWith("::")) return 0
        val hextet = h.substringBefore(':')
        if (hextet.isEmpty()) return 0
        return hextet.toIntOrNull(16)
    }
}
