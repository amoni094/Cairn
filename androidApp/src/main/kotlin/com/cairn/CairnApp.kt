package com.cairn

import android.app.Application
import com.cairn.core.db.AndroidPlatformContext
import dagger.hilt.android.HiltAndroidApp

/**
 * Cairn process entry. Hilt component root. Does not start the mesh
 * daemon here — [com.cairn.MainActivity] and boot bring it up so a
 * crashed Application object cannot silently re-announce MIX_CAPABLE.
 */
@HiltAndroidApp
class CairnApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AndroidPlatformContext.application = this
    }
}
