package com.privacymesh.core.db.room

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import com.privacymesh.core.db.ProfileConverters

/** Room schema v2. Migrations are explicit; never destructive. */
@Database(
    entities = [
        RoomConversation::class,
        RoomMessage::class,
        RoomPeer::class,
        RoomReplayTag::class,
    ],
    version = 2,
    exportSchema = false,
)
@TypeConverters(ProfileConverters::class)
abstract class PrivacyMeshRoom : RoomDatabase() {
    abstract fun conversationDao(): RoomConversationDao
    abstract fun messageDao(): RoomMessageDao
    abstract fun peerDao(): RoomPeerDao
    abstract fun replayTagDao(): RoomReplayTagDao

    companion object {
        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "ALTER TABLE conversations ADD COLUMN peer_x25519_public_key BLOB",
                )
            }
        }
    }
}
