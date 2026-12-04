package com.privacymesh.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkScheme = darkColorScheme(
    primary = MeshPrimary,
    onPrimary = MeshOnPrimary,
    background = MeshBg,
    onBackground = MeshOnBg,
    surface = MeshSurface,
    onSurface = MeshOnBg,
    surfaceVariant = MeshSurfaceHigh,
    onSurfaceVariant = MeshMuted,
    error = MeshDanger,
    onError = Color.White,
    tertiary = MeshOk,
)

/**
 * Privacy-first dark Material3 theme. Light theme is intentionally omitted.
 */
@Composable
fun PrivacyMeshTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DarkScheme,
        typography = PrivacyMeshTypography,
        content = content,
    )
}
