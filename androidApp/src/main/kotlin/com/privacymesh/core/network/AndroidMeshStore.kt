package com.privacymesh.core.network

import android.content.Context
import androidx.datastore.preferences.preferencesDataStore

internal val Context.meshStore by preferencesDataStore("privacy_mesh_settings")
