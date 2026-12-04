package com.privacymesh.desktop

import androidx.compose.ui.window.application
import com.privacymesh.desktop.di.DesktopModule
import com.privacymesh.desktop.ui.App
import org.koin.core.context.startKoin

fun main() {
    startKoin { modules(DesktopModule.module) }
    application {
        App(onClose = ::exitApplication)
    }
}
