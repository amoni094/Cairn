package com.privacymesh.core.db

import com.privacymesh.core.util.SecureLog
import java.io.File
import java.nio.file.Files
import java.sql.Connection
import java.sql.DriverManager
import java.sql.PreparedStatement
import java.sql.ResultSet
import java.sql.SQLException
import org.sqlite.mc.SQLiteMCSqlCipherConfig

/**
 * SQLCipher JDBC handle used by the JVM [AppDatabase] actual.
 *
 * Driver: `io.github.willena:sqlite-jdbc` (SQLite3MultipleCiphers). Cipher is
 * SQLCipher v4. The 32-byte passphrase is applied as a raw key
 * (`PRAGMA key = "x'<hex>'"`), so PBKDF2 is skipped.
 *
 * Existing Phase 1 plaintext files (`SQLite format 3` header) are encrypted
 * in place via `PRAGMA rekey` after selecting SQLCipher v4.
 */
internal class JvmDatabase(
    storagePath: String,
    passphrase: ByteArray,
) {
    private var _connection: Connection? = null

    internal val connection: Connection
        get() = _connection ?: error("JvmDatabase.connection used before SQLCipher open")

    init {
        require(passphrase.size == PASSPHRASE_BYTES && passphrase.any { it != 0.toByte() }) {
            "database passphrase must be 32 non-zero bytes"
        }
        try {
            openSqlCipher(storagePath, passphrase)
        } catch (t: Throwable) {
            runCatching { _connection?.close() }
            _connection = null
            throw t
        }
    }

    private fun openSqlCipher(storagePath: String, passphrase: ByteArray) {
        val dir = File(storagePath)
        dir.mkdirs()
        val file = File(dir, DatabaseNames.FILE)
        Class.forName("org.sqlite.JDBC")
        if (file.exists() && isPlaintextSqlite(file)) {
            encryptExistingPlaintext(file, passphrase)
        }
        _connection = openKeyed(file, passphrase)
        connection.autoCommit = true
        verifyKey(connection)
        connection.createStatement().use { st ->
            st.execute("PRAGMA journal_mode = WAL")
            st.execute("PRAGMA foreign_keys = ON")
            runCatching { st.execute("PRAGMA cipher_memory_security = ON") }
        }
        restrictOwnerOnly(file)
        migrate()
    }

    private fun encryptExistingPlaintext(file: File, passphrase: ByteArray) {
        SecureLog.w(TAG, "migrating plaintext desktop DB to SQLCipher")
        DriverManager.getConnection("jdbc:sqlite:${file.absolutePath}").use { plain ->
            plain.autoCommit = true
            configureSqlCipher(plain)
            runCatching {
                plain.createStatement().use { it.execute("PRAGMA wal_checkpoint(TRUNCATE)") }
            }
            applyPragmaKey(plain, passphrase, rekey = true)
            verifyKey(plain)
        }
        File(file.path + "-wal").delete()
        File(file.path + "-shm").delete()
        if (isPlaintextSqlite(file)) {
            error("SQLCipher migration failed: database file still plaintext")
        }
    }

    private fun migrate() {
        connection.createStatement().use { st ->
            st.execute(
                """
                CREATE TABLE IF NOT EXISTS ${DatabaseNames.TABLE_CONVERSATIONS} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    peer_mesh_id BLOB NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    last_message_time INTEGER NOT NULL,
                    profile_override TEXT,
                    peer_x25519_public_key BLOB,
                    identity_x25519 BLOB,
                    routing_mesh_id BLOB,
                    sign_public_key BLOB
                )
                """.trimIndent(),
            )
            st.execute(
                """
                CREATE TABLE IF NOT EXISTS ${DatabaseNames.TABLE_MESSAGES} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id INTEGER NOT NULL,
                    content BLOB NOT NULL,
                    sender_mesh_id BLOB NOT NULL,
                    timestamp INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    routing_profile TEXT NOT NULL,
                    FOREIGN KEY(conversation_id) REFERENCES ${DatabaseNames.TABLE_CONVERSATIONS}(id) ON DELETE CASCADE
                )
                """.trimIndent(),
            )
            st.execute(
                """
                CREATE TABLE IF NOT EXISTS ${DatabaseNames.TABLE_PEERS} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mesh_id BLOB NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    is_mix_capable INTEGER NOT NULL,
                    is_internet_capable INTEGER NOT NULL,
                    compellability_score REAL NOT NULL,
                    last_seen INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            st.execute(
                """
                CREATE TABLE IF NOT EXISTS ${DatabaseNames.TABLE_REPLAY_TAGS} (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tag_hash BLOB NOT NULL UNIQUE,
                    epoch INTEGER NOT NULL,
                    inserted_at INTEGER NOT NULL
                )
                """.trimIndent(),
            )
        }
    }

    fun query(sql: String, bind: (PreparedStatement) -> Unit = {}): ResultSet {
        val ps = connection.prepareStatement(sql)
        try {
            bind(ps)
            return ClosingResultSet(ps.executeQuery(), ps)
        } catch (t: Throwable) {
            ps.close()
            throw t
        }
    }

    fun <T> queryList(
        sql: String,
        bind: (PreparedStatement) -> Unit = {},
        map: (ResultSet) -> T,
    ): List<T> = query(sql, bind).use { rs ->
        buildList {
            while (rs.next()) add(map(rs))
        }
    }

    fun <T> queryOne(
        sql: String,
        bind: (PreparedStatement) -> Unit = {},
        map: (ResultSet) -> T,
    ): T? = query(sql, bind).use { rs ->
        if (rs.next()) map(rs) else null
    }

    fun queryInt(sql: String, bind: (PreparedStatement) -> Unit = {}): Int =
        queryOne(sql, bind) { it.getInt(1) } ?: 0

    fun update(sql: String, bind: (PreparedStatement) -> Unit = {}): Int {
        connection.prepareStatement(sql).use { ps ->
            bind(ps)
            return ps.executeUpdate()
        }
    }

    fun insert(sql: String, bind: (PreparedStatement) -> Unit = {}): Long {
        connection.prepareStatement(sql, java.sql.Statement.RETURN_GENERATED_KEYS).use { ps ->
            bind(ps)
            ps.executeUpdate()
            ps.generatedKeys.use { keys ->
                return if (keys.next()) keys.getLong(1) else 0L
            }
        }
    }

    fun close() {
        _connection?.close()
        _connection = null
    }

    companion object {
        private const val TAG = "JvmDatabase"
        private const val PASSPHRASE_BYTES = 32
        private val SQLITE_HEADER = "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII)

        internal fun isPlaintextSqlite(file: File): Boolean {
            if (!file.exists() || file.length() < SQLITE_HEADER.size) return false
            val header = file.inputStream().use { it.readNBytes(SQLITE_HEADER.size) }
            return header.contentEquals(SQLITE_HEADER)
        }

        private fun openKeyed(file: File, passphrase: ByteArray): Connection {
            val cfg = SQLiteMCSqlCipherConfig.getV4Defaults()
                .withRawUnsaltedKey(passphrase.copyOf())
                .build()
            return try {
                cfg.createConnection("jdbc:sqlite:${file.absolutePath}")
            } catch (t: Throwable) {
                throw IllegalStateException("SQLCipher refused the database key", t)
            }
        }

        private fun hexKey(passphrase: ByteArray): String =
            passphrase.joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }

        private fun configureSqlCipher(conn: Connection) {
            try {
                execSelect(conn, "SELECT sqlite3mc_config('cipher', 'sqlcipher')")
                execSelect(conn, "SELECT sqlite3mc_config('sqlcipher', 'legacy', 4)")
            } catch (_: SQLException) {
                execSelect(conn, "SELECT wxsqlite3_config('cipher', 'sqlcipher')")
                execSelect(conn, "SELECT wxsqlite3_config('sqlcipher', 'legacy', 4)")
            }
        }

        private fun execSelect(conn: Connection, sql: String) {
            conn.createStatement().use { st -> st.executeQuery(sql).close() }
        }

        private fun applyPragmaKey(conn: Connection, passphrase: ByteArray, rekey: Boolean) {
            val hex = hexKey(passphrase)
            val pragma = if (rekey) "rekey" else "key"
            conn.createStatement().use { st ->
                st.execute("PRAGMA $pragma = \"x'$hex'\"")
            }
        }

        private fun verifyKey(conn: Connection) {
            try {
                conn.createStatement().use { st ->
                    st.executeQuery("SELECT count(*) FROM sqlite_master").use { rs ->
                        if (!rs.next()) error("SQLCipher key verification returned no row")
                    }
                }
            } catch (t: Throwable) {
                throw IllegalStateException("SQLCipher refused the database key", t)
            }
        }

        private fun restrictOwnerOnly(file: File) {
            try {
                Files.setPosixFilePermissions(
                    file.toPath(),
                    setOf(
                        java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                        java.nio.file.attribute.PosixFilePermission.OWNER_WRITE,
                    ),
                )
            } catch (_: UnsupportedOperationException) {
                SecureLog.w(TAG, "could not set 0600 on sqlite file")
            }
        }
    }

    private class ClosingResultSet(
        private val rs: ResultSet,
        private val ps: PreparedStatement,
    ) : ResultSet by rs {
        override fun close() {
            try {
                rs.close()
            } finally {
                ps.close()
            }
        }
    }
}
