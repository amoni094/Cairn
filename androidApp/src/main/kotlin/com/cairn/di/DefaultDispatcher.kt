package com.cairn.di

import javax.inject.Qualifier

/** Qualifier for [kotlinx.coroutines.Dispatchers.Default]. */
@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class DefaultDispatcher
