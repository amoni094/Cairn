package com.privacymesh.core.network.bearers

import com.privacymesh.core.routing.BearerType
import kotlinx.coroutines.flow.StateFlow

/**
 * One radio or overlay interface. Implementations that talk to Android APIs
 * are stubs until device testing; they must not crash without hardware.
 */
interface Bearer {
    val type: BearerType
    val isUp: StateFlow<Boolean>
    suspend fun start()
    suspend fun stop()
}
