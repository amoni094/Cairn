package com.cairn.di

import com.cairn.core.routing.AdvancedRoutingConfig
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

/**
 * Bearer implementations are constructor-injected; [com.cairn.di.AppModule]
 * wires [com.cairn.core.network.BearerManager].
 *
 * [AdvancedRoutingConfig] is provided as DEFAULT at graph creation. PathSelector
 * re-reads [com.cairn.core.network.MeshPreferences] on every select, so UI
 * saves take effect without restart. AU hard-reject is not configurable here.
 */
@Module
@InstallIn(SingletonComponent::class)
object NetworkModule {
    @Provides
    @Singleton
    fun advancedRoutingConfig(): AdvancedRoutingConfig = AdvancedRoutingConfig.DEFAULT
}
