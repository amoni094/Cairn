package com.privacymesh.core.db

import android.content.Context

/**
 * Process-wide Application context for Room. Set from CairnApp.onCreate
 * before any AppDatabase construction.
 */
object AndroidPlatformContext {
    @Volatile
    var application: Context? = null
}
