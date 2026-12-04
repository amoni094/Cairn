package com.privacymesh.core.db

import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.dao.ReplayTagDao

/**
 * Encrypted local store opened at [storagePath] with [passphrase].
 *
 * Android: Room + SQLCipher 4.5.4, cipher_memory_security=ON, WAL.
 * JVM: SQLite JDBC. Phase 1 does not apply SQLCipher PRAGMA key — the file
 * is plaintext SQLite. Treat desktop DB as protected only by OS user ACLs
 * until sqlcipher amalgamation is linked.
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
