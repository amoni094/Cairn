package com.cairn.di

import android.app.ActivityManager
import android.content.Context
import com.cairn.core.crypto.KeyManager
import com.cairn.core.crypto.NaclBridge
import com.cairn.core.network.AndroidTorAvailability
import com.cairn.core.network.BearerManager
import com.cairn.core.network.DummyPartnerGate
import com.cairn.core.network.MeshPreferences
import com.cairn.core.network.ReticulumBridge
import com.cairn.core.network.TorAvailability
import com.cairn.core.network.AndroidMeshPreferences
import com.cairn.core.network.bearers.BleBearerManager
import com.cairn.core.network.bearers.LoraBearerManager
import com.cairn.core.network.bearers.TorBearerManager
import com.cairn.core.network.bearers.WifiDirectBearerManager
import com.cairn.core.network.bearers.WifiLanBearerManager
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers

@Module
@InstallIn(SingletonComponent::class)
object AppModule {
    @Provides
    @IoDispatcher
    fun io(): CoroutineDispatcher = Dispatchers.IO

    @Provides
    @DefaultDispatcher
    fun defaultDispatcher(): CoroutineDispatcher = Dispatchers.Default

    @Provides
    @Singleton
    fun keyManager(@ApplicationContext context: Context, nacl: NaclBridge): KeyManager =
        KeyManager(nacl, context.filesDir.absolutePath)

    @Provides
    @Singleton
    fun meshPreferences(impl: AndroidMeshPreferences): MeshPreferences = impl

    @Provides
    @Singleton
    fun dummyPartnerGate(@ApplicationContext context: Context): DummyPartnerGate =
        DummyPartnerGate(context)

    @Provides
    @Singleton
    fun reticulum(@ApplicationContext context: Context): ReticulumBridge {
        val am = context.getSystemService(ActivityManager::class.java)
        return ReticulumBridge(isLowRam = am?.isLowRamDevice == true)
    }

    @Provides
    @Singleton
    fun torAvailability(
        @ApplicationContext context: Context,
        prefs: MeshPreferences,
    ): TorAvailability = AndroidTorAvailability(context, profileProvider = { prefs.cachedProfile })

    @Provides
    @Singleton
    fun bearerManager(
        ble: BleBearerManager,
        lora: LoraBearerManager,
        wifiDirect: WifiDirectBearerManager,
        wifiLan: WifiLanBearerManager,
        tor: TorBearerManager,
        prefs: MeshPreferences,
        torAvailability: TorAvailability,
    ): BearerManager = BearerManager(
        listOf(ble, lora, wifiDirect, wifiLan, tor),
        profileProvider = { prefs.cachedProfile },
        torAvailability = torAvailability,
    )
}
