package com.privacymesh.core.db

import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.dao.ReplayTagDao

/**
 * Encrypted local store opened at [storagePath] with [passphrase].
 *
 * Android: Room + SQLCipher 4.5.4, cipher_memory_security=ON, WAL.
 * JVM: SQLCipher 4 via sqlite-jdbc-crypt. Raw 32-byte key; plaintext Phase 1
 * files are migrated in place.
 *
 * Preconditions: [passphrase] is 32 non-zero bytes. Caller wipes it after open.
 */
expect class AppDatabase(storagePath: String, passphrase: ByteArray) {
    fun messageDao(): MessageDao
    fun conversationDao(): ConversationDao
    fun peerDao(): PeerDao
    fun replayTagDao(): ReplayTagDao
    fun wipeWal()
}
