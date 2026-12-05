package com.privacymesh.desktop.ui

/** Desktop navigation destinations. SOS is Android-only and is not listed. */
sealed interface DesktopScreen {
    data object Home : DesktopScreen
    data class Conversation(val conversationId: Long) : DesktopScreen
    data object Settings : DesktopScreen
    data object AdvancedConfig : DesktopScreen
}
