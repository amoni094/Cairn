package com.privacymesh.core.network

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO

actual fun createRendezvousHttpClient(): HttpClient = HttpClient(CIO)
