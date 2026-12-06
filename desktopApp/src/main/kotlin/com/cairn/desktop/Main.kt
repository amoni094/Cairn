package com.cairn.desktop

import androidx.compose.ui.window.application
import com.cairn.desktop.di.DesktopModule
import com.cairn.desktop.ui.App
import org.koin.core.context.startKoin

/**
 * Compose Desktop entry: Koin then the main window.
 * [com.cairn.desktop.tun.DesktopTunnelManager] is started from [App]
 * (SOCKS5 always; TUN best-effort) and owns [com.cairn.desktop.daemon.DesktopDaemon].
 */
fun main() {
    startKoin { modules(DesktopModule.module) }
    application {
        App(onClose = ::exitApplication)
    }
}
