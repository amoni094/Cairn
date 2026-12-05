package com.privacymesh.core.db

import java.io.File
import java.sql.DriverManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail

class DesktopDbEncryptionTest {

    @Test
    fun encryptedDbRoundTripWrongKeyFails() {
        val dir = File(System.getProperty("java.io.tmpdir"), "pm-sqlcipher-${System.nanoTime()}")
        assertTrue(dir.mkdirs())
        try {
            val pass = ByteArray(32) { 7 }
            val wrong = ByteArray(32) { 9 }
            JvmDatabase(dir.absolutePath, pass).useDb { db ->
                db.insert(
                    """
                    INSERT INTO ${DatabaseNames.TABLE_CONVERSATIONS}
                    (peer_mesh_id, display_name, last_message_time)
                    VALUES (?,?,?)
                    """.trimIndent(),
                ) { ps ->
                    ps.setBytes(1, ByteArray(16) { 1 })
                    ps.setString(2, "peer")
                    ps.setLong(3, 1L)
                }
            }

            val file = File(dir, DatabaseNames.FILE)
            assertTrue(file.exists())
            assertFalse(JvmDatabase.isPlaintextSqlite(file), "SQLCipher file must not use plaintext SQLite header")

            JvmDatabase(dir.absolutePath, pass).useDb { db ->
                assertEquals(1, db.queryInt("SELECT count(*) FROM ${DatabaseNames.TABLE_CONVERSATIONS}"))
            }

            try {
                JvmDatabase(dir.absolutePath, wrong).close()
                fail("opening with the wrong SQLCipher key must fail")
            } catch (t: Throwable) {
                val msg = t.message.orEmpty() + (t.cause?.message.orEmpty())
                assertTrue(
                    msg.contains("SQLCipher") || msg.contains("key") || t is IllegalStateException,
                    "wrong key should be refused, got $t",
                )
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun plaintextDbIsMigratedThenReadableOnlyWithKey() {
        val dir = File(System.getProperty("java.io.tmpdir"), "pm-sqlcipher-mig-${System.nanoTime()}")
        assertTrue(dir.mkdirs())
        try {
            val file = File(dir, DatabaseNames.FILE)
            Class.forName("org.sqlite.JDBC")
            DriverManager.getConnection("jdbc:sqlite:${file.absolutePath}").use { conn ->
                conn.createStatement().use { st ->
                    st.execute(
                        """
                        CREATE TABLE ${DatabaseNames.TABLE_CONVERSATIONS} (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            peer_mesh_id BLOB NOT NULL UNIQUE,
                            display_name TEXT NOT NULL,
                            last_message_time INTEGER NOT NULL,
                            profile_override TEXT,
                            peer_x25519_public_key BLOB
                        )
                        """.trimIndent(),
                    )
                    st.execute(
                        "INSERT INTO ${DatabaseNames.TABLE_CONVERSATIONS}" +
                            "(peer_mesh_id, display_name, last_message_time) VALUES (x'01', 'old', 42)",
                    )
                }
            }
            assertTrue(JvmDatabase.isPlaintextSqlite(file))

            val pass = ByteArray(32) { 3 }
            JvmDatabase(dir.absolutePath, pass).useDb { db ->
                assertEquals(1, db.queryInt("SELECT count(*) FROM ${DatabaseNames.TABLE_CONVERSATIONS}"))
            }
            assertFalse(JvmDatabase.isPlaintextSqlite(file))
        } finally {
            dir.deleteRecursively()
        }
    }

    private inline fun JvmDatabase.useDb(block: (JvmDatabase) -> Unit) {
        try {
            block(this)
        } finally {
            close()
        }
    }
}
