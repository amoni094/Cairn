package com.privacymesh.di

import android.content.Context
import com.privacymesh.core.crypto.KeyManager
import com.privacymesh.core.db.AndroidPlatformContext
import com.privacymesh.core.db.AppDatabase
import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.util.AppResult
import com.privacymesh.core.util.wipe
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking

@Module
@InstallIn(SingletonComponent::class)
object DatabaseModule {
    /**
     * Opens SQLCipher. Passphrase unwrap runs on Dispatchers.IO; Hilt first
     * inject may still block a background binder thread via [runBlocking].
     */
    @Provides
    @Singleton
    fun database(
        @ApplicationContext context: Context,
        keyManager: KeyManager,
    ): AppDatabase {
        AndroidPlatformContext.application = context.applicationContext
        // This runs on the Hilt component init thread — ensure injected on a
        // background thread or via lazy. Dispatchers.IO unblocks the binder.
        val passphrase = runBlocking(Dispatchers.IO) {
            when (val r = keyManager.databasePassphrase()) {
                is AppResult.Success -> r.value
                is AppResult.Failure -> error("database passphrase unavailable: ${r.message}")
            }
        }
        return try {
            AppDatabase(context.filesDir.absolutePath, passphrase)
        } finally {
            passphrase.wipe()
        }
    }

    @Provides
    fun peerDao(database: AppDatabase): PeerDao = database.peerDao()

    @Provides
    fun conversationDao(database: AppDatabase): ConversationDao = database.conversationDao()

    @Provides
    fun messageDao(database: AppDatabase): MessageDao = database.messageDao()

    @Provides
    fun replayTagDao(database: AppDatabase): ReplayTagDao = database.replayTagDao()
}
