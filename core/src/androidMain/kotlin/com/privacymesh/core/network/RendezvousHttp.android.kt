package com.privacymesh.core.network

import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp
import java.net.Authenticator
import java.net.InetSocketAddress
import java.net.PasswordAuthentication
import java.net.Proxy

actual fun createRendezvousHttpClient(torEndpoint: TorEndpoint?): HttpClient {
    if (torEndpoint != null) {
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
    return HttpClient(OkHttp) {
        engine {
            if (torEndpoint != null) {
                val ep = torEndpoint
                config {
                    proxy(
                        Proxy(
                            Proxy.Type.SOCKS,
                            InetSocketAddress(ep.host, ep.port),
                        ),
                    )
                }
            }
        }
    }
}
