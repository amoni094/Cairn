package com.privacymesh.core.db

import androidx.room.Room
import com.privacymesh.core.db.dao.ConversationDao
import com.privacymesh.core.db.dao.MessageDao
import com.privacymesh.core.db.dao.PeerDao
import com.privacymesh.core.db.dao.ReplayTagDao
import com.privacymesh.core.db.room.PrivacyMeshRoom
import net.sqlcipher.database.SQLiteDatabase
import net.sqlcipher.database.SupportFactory
import java.io.File

/**
 * Room + SQLCipher actual. Requires [AndroidPlatformContext.application] set.
 * Refuses a zero passphrase. WAL + cipher_memory_security=ON.
 */
actual class AppDatabase actual constructor(
    storagePath: String,
    passphrase: ByteArray,
) {
    private val room: PrivacyMeshRoom
    private val conversations: ConversationDao
    private val messages: MessageDao
    private val peers: PeerDao
    private val replay: ReplayTagDao

    init {
        require(passphrase.size == PASSPHRASE_BYTES && passphrase.any { it != 0.toByte() }) {
            "SQLCipher passphrase must be 32 non-zero bytes"
        }
        val context = requireNotNull(AndroidPlatformContext.application) {
            "AndroidPlatformContext.application must be set before opening AppDatabase"
        }
        SQLiteDatabase.loadLibs(context)
        val factory = SupportFactory(passphrase.copyOf(), null, true)
        val dbFile = File(storagePath, DatabaseNames.FILE)
        room = Room.databaseBuilder(context, PrivacyMeshRoom::class.java, dbFile.absolutePath)
            .openHelperFactory(factory)
            .addMigrations(PrivacyMeshRoom.MIGRATION_1_2, PrivacyMeshRoom.MIGRATION_2_3)
            .build()
        conversations = AndroidConversationDao(room.conversationDao())
        messages = AndroidMessageDao(room.messageDao())
        peers = AndroidPeerDao(room.peerDao())
        replay = AndroidReplayTagDao(room.replayTagDao())
        room.openHelper.writableDatabase.execSQL("PRAGMA cipher_memory_security = ON")
        room.openHelper.writableDatabase.execSQL("PRAGMA journal_mode = WAL")
    }

    actual fun messageDao(): MessageDao = messages
    actual fun conversationDao(): ConversationDao = conversations
    actual fun peerDao(): PeerDao = peers
    actual fun replayTagDao(): ReplayTagDao = replay

    actual fun wipeWal() {
        val db = room.openHelper.writableDatabase
        db.query("PRAGMA wal_checkpoint(TRUNCATE)").close()
        db.query("PRAGMA cipher_memory_security = ON").close()
    }

    companion object {
        private const val PASSPHRASE_BYTES = 32
    }
}
