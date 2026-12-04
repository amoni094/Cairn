package com.privacymesh.core.db

import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.dao.ReplayTagDao

/**
 * JVM actual backed by [JvmDatabase] (sqlite-jdbc). See JvmDatabase KDoc for
 * the Phase 1 SQLCipher gap.
 */
actual class AppDatabase actual constructor(
    storagePath: String,
    passphrase: ByteArray,
) {
    private val engine = JvmDatabase(storagePath, passphrase)
    private val conversations = JvmConversationDao(engine)
    private val messages = JvmMessageDao(engine)
    private val peers = JvmPeerDao(engine)
    private val replay = JvmReplayTagDao(engine)

    actual fun messageDao(): MessageDao = messages
    actual fun conversationDao(): ConversationDao = conversations
    actual fun peerDao(): PeerDao = peers
    actual fun replayTagDao(): ReplayTagDao = replay

    actual fun wipeWal() {
        engine.connection.createStatement().use { it.execute("PRAGMA wal_checkpoint(TRUNCATE)") }
    }
}
