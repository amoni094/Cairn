package com.privacymesh.desktop

import androidx.compose.ui.window.application
import com.privacymesh.desktop.di.DesktopModule
import com.privacymesh.desktop.ui.App
import org.koin.core.context.startKoin

/**
 * Compose Desktop entry: Koin then the main window.
 * [com.privacymesh.desktop.tun.DesktopTunnelManager] is started from [App]
 * (SOCKS5 always; TUN best-effort) and owns [com.privacymesh.desktop.daemon.DesktopDaemon].
 */
fun main() {
    startKoin { modules(DesktopModule.module) }
    application {
        App(onClose = ::exitApplication)
    }
}
