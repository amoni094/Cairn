package com.privacymesh.core.db

import android.content.Context

/**
 * Process-wide Application context for Room. Set from PrivacyMeshApp.onCreate
 * before any AppDatabase construction.
 */
object AndroidPlatformContext {
    @Volatile
    var application: Context? = null
}
