package com.privacymesh.core.network

import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp

actual fun createRendezvousHttpClient(): HttpClient = HttpClient(OkHttp)
