package com.privacymesh

import android.app.Application
import com.privacymesh.core.db.AndroidPlatformContext
import dagger.hilt.android.HiltAndroidApp

/**
 * PrivacyMesh process entry. Hilt component root. Does not start the mesh
 * daemon here — [com.privacymesh.MainActivity] and boot bring it up so a
 * crashed Application object cannot silently re-announce MIX_CAPABLE.
 */
@HiltAndroidApp
class PrivacyMeshApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AndroidPlatformContext.application = this
    }
}
