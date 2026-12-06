package com.cairn.core.network

import io.ktor.client.HttpClient

expect fun createRendezvousHttpClient(torEndpoint: TorEndpoint? = null): HttpClient
