package com.privacymesh.di

import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

/** Bearer implementations are constructor-injected; [com.privacymesh.di.AppModule] wires [com.privacymesh.core.network.BearerManager]. */
@Module
@InstallIn(SingletonComponent::class)
object NetworkModule
