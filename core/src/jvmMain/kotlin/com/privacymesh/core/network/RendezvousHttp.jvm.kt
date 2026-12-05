package com.privacymesh.core.network

import io.ktor.client.HttpClient
import io.ktor.client.engine.ProxyBuilder
import io.ktor.client.engine.cio.CIO
import java.net.Authenticator
import java.net.PasswordAuthentication

actual fun createRendezvousHttpClient(torEndpoint: TorEndpoint?): HttpClient {
    if (torEndpoint != null) {
        installRendezvousSocksAuth()
    }
    return HttpClient(CIO) {
        engine {
            if (torEndpoint != null) {
                proxy = ProxyBuilder.socks(torEndpoint.host, torEndpoint.port)
            }
        }
    }
}

private fun installRendezvousSocksAuth() {
    Authenticator.setDefault(
        object : Authenticator() {
            override fun getPasswordAuthentication(): PasswordAuthentication {
                return PasswordAuthentication(
                    TorIsolate.RENDEZVOUS,
                    TorIsolate.PASSWORD.toCharArray(),
                )
            }
        },
    )
}
