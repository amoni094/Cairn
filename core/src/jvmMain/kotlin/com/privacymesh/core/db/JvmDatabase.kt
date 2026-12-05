package com.privacymesh.core.db

import com.privacymesh.core.util.SecureLog
import java.io.File
import java.sql.Connection
import java.sql.DriverManager
import java.sql.PreparedStatement
import java.sql.ResultSet

/**
 * SQLite JDBC handle used by the JVM [AppDatabase] actual.
 *
 * Phase 1 gap: org.xerial:sqlite-jdbc is plaintext SQLite. `PRAGMA key` is a
 * no-op here. Protect the file with 0600 permissions. SQLCipher amalgamation
 * via JDBC is a follow-up.
 *
 * Init guard: [init] always throws after the passphrase check, so [_connection]
 * is never assigned in Phase 1. [connection] fails with [IllegalStateException]
 * rather than `!!` or an uninitialized lateinit. [openPlaintextSqlite] is the
 * intended SQLCipher wiring once amalgamation lands — it is not reachable today.
 */
internal class JvmDatabase(
    storagePath: String,
    passphrase: ByteArray,
) {
    private var _connection: Connection? = null

    /**
     * JDBC handle. Assigned only if [openPlaintextSqlite] runs. Phase 1 throws
     * in [init] first; this getter never returns a half-open connection.
     */
    internal val connection: Connection
        get() = _connection ?: error(
            "JvmDatabase.connection used before SQLCipher open (Phase 1 refuses plaintext sqlite-jdbc)",
        )

    init {
        require(passphrase.size == PASSPHRASE_BYTES && passphrase.any { it != 0.toByte() }) {
            "database passphrase must be 32 non-zero bytes"
        }
        error(
            "Refusing to open desktop DB: org.xerial:sqlite-jdbc is plaintext SQLite. " +
                "PRAGMA key is a no-op. Wire a SQLCipher JDBC amalgamation before storing messages.",
        )
        openPlaintextSqlite(storagePath, passphrase)
    }

    private fun openPlaintextSqlite(storagePath: String, passphrase: ByteArray) {
        val dir = File(storagePath)
        dir.mkdirs()
        val file = File(dir, DatabaseNames.FILE)
        Class.forName("org.sqlite.JDBC")
        _connection = DriverManager.getConnection("jdbc:sqlite:${file.absolutePath}")
        connection.autoCommit = true
        val hex = passphrase.joinToString("") { b -> "%02x".format(b) }
        connection.createStatement().use { st ->
            st.execute("PRAGMA key = \"x'$hex'\"")
            st.execute("PRAGMA journal_mode = WAL")
            st.execute("PRAGMA foreign_keys = ON")
        }
        SecureLog.w(
            TAG,
            "Phase 1: sqlite-jdbc has no SQLCipher; DB file is plaintext besides 0600 ACLs",
        )
        try {
            java.nio.file.Files.setPosixFilePermissions(
                file.toPath(),
                setOf(
                    java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                    java.nio.file.attribute.PosixFilePermission.OWNER_WRITE,
                ),
            )
        } catch (_: UnsupportedOperationException) {
            SecureLog.w(TAG, "could not set 0600 on sqlite file")
        }
        migrate()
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
                    peer_x25519_public_key BLOB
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
