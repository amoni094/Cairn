package com.privacymesh.core.network.bearers

import com.privacymesh.core.routing.BearerType
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Wi-Fi Direct bearer.
 *
 * TODO: WifiP2pManager initialize + requestPeers. ACCESS_FINE_LOCATION is
 * declared only for this scan path.
 */
@Singleton
class WifiDirectBearerManager @Inject constructor() : Bearer by StubUpBearer(
    type = BearerType.WIFI_DIRECT,
    tag = "WifiDirect",
    startLog = "start stub — no P2P discovery issued",
)
