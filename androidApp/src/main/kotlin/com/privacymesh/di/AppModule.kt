package com.privacymesh.di

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.BatteryManager
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.crypto.NaclBridge
import com.privacymesh.core.network.BearerManager
import com.privacymesh.core.network.MeshPreferences
import com.privacymesh.core.network.ReticulumBridge
import com.privacymesh.core.network.AndroidMeshPreferences
import com.privacymesh.core.network.bearers.BleBearerManager
import com.privacymesh.core.network.bearers.TorBearerManager
import com.privacymesh.core.network.bearers.WifiDirectBearerManager
import com.privacymesh.core.network.bearers.WifiLanBearerManager
import com.privacymesh.core.sos.BatteryReader
import com.privacymesh.core.sos.EmergencyDialer
import com.privacymesh.core.sos.SosManager
import com.privacymesh.core.sos.SosTransmitter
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
    fun reticulum(@ApplicationContext context: Context): ReticulumBridge {
        val am = context.getSystemService(ActivityManager::class.java)
        return ReticulumBridge(isLowRam = am?.isLowRamDevice == true)
    }

    @Provides
    @Singleton
    fun bearerManager(
        ble: BleBearerManager,
        wifiDirect: WifiDirectBearerManager,
        wifiLan: WifiLanBearerManager,
        tor: TorBearerManager,
    ): BearerManager = BearerManager(listOf(ble, wifiDirect, wifiLan, tor))

    @Provides
    @Singleton
    fun batteryReader(@ApplicationContext context: Context): BatteryReader = BatteryReader {
        val bm = context.getSystemService(Context.BATTERY_SERVICE) as BatteryManager
        bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
    }

    @Provides
    @Singleton
    fun emergencyDialer(@ApplicationContext context: Context): EmergencyDialer = EmergencyDialer {
        val intent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:000")).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
        true
    }

    @Provides
    @Singleton
    fun sosTransmitter(
        reticulum: ReticulumBridge,
        bearers: BearerManager,
        dialer: EmergencyDialer,
    ): SosTransmitter = SosTransmitter(reticulum, bearers, dialer)

    @Provides
    @Singleton
    fun sosManager(
        keyManager: KeyManager,
        transmitter: SosTransmitter,
        battery: BatteryReader,
    ): SosManager = SosManager(keyManager, transmitter, battery)
}
