package com.privacymesh.core.network

import io.ktor.client.HttpClient

expect fun createRendezvousHttpClient(): HttpClient
