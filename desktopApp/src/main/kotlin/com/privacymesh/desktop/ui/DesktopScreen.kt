package com.privacymesh.desktop.ui

/** Desktop navigation destinations. */
sealed interface DesktopScreen {
    data object Tunnel : DesktopScreen
    data object Settings : DesktopScreen
    data object AdvancedConfig : DesktopScreen
}
