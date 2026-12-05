package com.privacymesh.core.network.bearers

import com.privacymesh.core.routing.BearerType
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Wi-Fi LAN / mDNS-style local discovery.
 *
 * TODO: NsdManager registration once Reticulum UDP interface is wired.
 */
@Singleton
class WifiLanBearerManager @Inject constructor() : Bearer by StubUpBearer(
    type = BearerType.WIFI_LAN,
    tag = "WifiLan",
    startLog = "start stub — no NSD discovery issued",
)
