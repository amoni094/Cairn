package com.privacymesh.core.network

/** Non-loopback host:port strings currently bound on this node. */
expect object LocalListenAddresses {
    fun current(port: Int = RendezvousClient.DEFAULT_LISTEN_PORT): List<String>
}
