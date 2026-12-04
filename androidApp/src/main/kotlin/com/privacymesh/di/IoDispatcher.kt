package com.privacymesh.di

import javax.inject.Qualifier

/** Qualifier for [kotlinx.coroutines.Dispatchers.IO]. */
@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class IoDispatcher
