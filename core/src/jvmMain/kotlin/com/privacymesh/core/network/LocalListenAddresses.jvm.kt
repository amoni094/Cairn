package com.privacymesh.core.network

import java.net.Inet6Address
import java.net.NetworkInterface

actual object LocalListenAddresses {
    actual fun current(port: Int): List<String> = collectListenAddresses(port)
}

internal fun collectListenAddresses(port: Int): List<String> {
    val out = mutableListOf<String>()
    val nics = runCatching { NetworkInterface.getNetworkInterfaces()?.toList() }.getOrNull()
        ?: return out
    for (ni in nics) {
        if (!ni.isUp || ni.isLoopback) continue
        for (addr in ni.inetAddresses) {
            if (addr.isLoopbackAddress || addr.isLinkLocalAddress) continue
            val host = addr.hostAddress ?: continue
            val clean = host.substringBefore('%')
            if (addr is Inet6Address) {
                out += "[$clean]:$port"
            } else {
                out += "$clean:$port"
            }
        }
    }
    return Rfc1918Addresses.filter(out)
}
