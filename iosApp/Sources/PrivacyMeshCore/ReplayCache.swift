import Foundation
import SQLite3

/// Dual-HMAC Bloom + insertion-ordered LRU. Evicts oldest half at 400k, cap 500k.
/// Tags persist in SQLite (`replay_tags.db` in the app-group container) so Network
/// Extension restarts cannot re-accept captured onion tags.
final class ReplayCache {
    static let maxTags = 500_000
    static let evictThreshold = 400_000
    static let bloomBits = 1 << 16
    static let appGroupId = "group.com.privacymesh"
    static let dbFileName = "replay_tags.db"

    private let lock = NSLock()
    private var bloom: [Bool]
    private var tags: [Data] = []
    private var set: Set<Data> = []
    private let k1: Data
    private let k2: Data
    private let dbURL: URL?
    private var db: OpaquePointer?

    init(dbURL: URL? = ReplayCache.defaultDbURL()) {
        bloom = [Bool](repeating: false, count: Self.bloomBits)
        k1 = HkdfHelper.derive(ikm: Data(repeating: 0x01, count: 32), info: "replay-bloom-k1", length: 32)
        k2 = HkdfHelper.derive(ikm: Data(repeating: 0x02, count: 32), info: "replay-bloom-k2", length: 32)
        self.dbURL = dbURL
    }

    deinit {
        if let db { sqlite3_close(db) }
    }

    static func defaultDbURL() -> URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: appGroupId)?
            .appendingPathComponent(dbFileName)
    }

    /// Load persisted tags into the in-memory Bloom filter. Call before accepting packets.
    func warmup() {
        lock.lock(); defer { lock.unlock() }
        openDbIfNeeded()
        loadAllFromSqlite()
    }

    func seen(_ tag: Data, epoch: Int64 = 0) -> Bool {
        _ = epoch
        lock.lock(); defer { lock.unlock() }
        if !bloomMaybe(tag) { return false }
        return set.contains(tag)
    }

    /// Returns true if already recorded (drop). Records otherwise.
    func checkAndRemember(_ tag: Data, epoch: Int64 = 0) -> Bool {
        _ = epoch
        lock.lock(); defer { lock.unlock() }
        if bloomMaybe(tag) && set.contains(tag) { return true }
        record(tag)
        return false
    }

    func remember(_ tag: Data, epoch: Int64 = 0) {
        _ = epoch
        lock.lock(); defer { lock.unlock() }
        record(tag)
    }

    func wipe() {
        lock.lock(); defer { lock.unlock() }
        bloom = [Bool](repeating: false, count: Self.bloomBits)
        tags.removeAll()
        set.removeAll()
        persistWipe()
    }

    /// INSERT OR IGNORE into SQLite; only add to Bloom if the row was actually inserted.
    private func record(_ tag: Data) {
        if db != nil {
            guard persistInsert(tag) else { return }
            bloomInsert(tag)
            if set.insert(tag).inserted {
                tags.append(tag)
            }
            evictIfNeeded()
            return
        }
        bloomInsert(tag)
        if set.insert(tag).inserted {
            tags.append(tag)
            evictIfNeeded()
        }
    }

    private func evictIfNeeded() {
        if tags.count < Self.evictThreshold { return }
        let keep = max(Self.maxTags / 2, 1)
        let drop = max(tags.count - keep, 0)
        if drop <= 0 { return }
        persistDeleteOldest(drop)
        loadAllFromSqlite()
        if db == nil {
            let removed = tags.prefix(drop)
            tags.removeFirst(drop)
            for t in removed { set.remove(t) }
            rebuildBloom()
        }
    }

    private func rebuildBloom() {
        bloom = [Bool](repeating: false, count: Self.bloomBits)
        for t in tags { bloomInsert(t) }
    }

    private func bloomMaybe(_ tag: Data) -> Bool {
        bloom[bloomBit1(tag)] && bloom[bloomBit2(tag)]
    }

    private func bloomInsert(_ tag: Data) {
        bloom[bloomBit1(tag)] = true
        bloom[bloomBit2(tag)] = true
    }

    private func bloomBit1(_ tag: Data) -> Int {
        let h = HkdfHelper.hmacSha256(key: k1, data: tag)
        return (Int(h[0]) | (Int(h[1]) << 8)) % Self.bloomBits
    }

    private func bloomBit2(_ tag: Data) -> Int {
        let h = HkdfHelper.hmacSha256(key: k2, data: tag)
        return (Int(h[0]) | (Int(h[1]) << 8)) % Self.bloomBits
    }

    private func openDbIfNeeded() {
        guard db == nil, let dbURL else { return }
        let dir = dbURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var handle: OpaquePointer?
        guard sqlite3_open(dbURL.path, &handle) == SQLITE_OK, let handle else {
            if let handle { sqlite3_close(handle) }
            return
        }
        sqlite3_exec(handle, "PRAGMA journal_mode=WAL", nil, nil, nil)
        sqlite3_exec(handle, "PRAGMA synchronous=NORMAL", nil, nil, nil)
        sqlite3_busy_timeout(handle, 1000)
        let sql = "CREATE TABLE IF NOT EXISTS replay_tags (tag BLOB PRIMARY KEY, inserted_at INTEGER NOT NULL)"
        guard sqlite3_exec(handle, sql, nil, nil, nil) == SQLITE_OK else {
            sqlite3_close(handle)
            return
        }
        db = handle
        excludeFromIcloudBackup(dbURL)
        excludeFromIcloudBackup(URL(fileURLWithPath: dbURL.path + "-wal"))
        excludeFromIcloudBackup(URL(fileURLWithPath: dbURL.path + "-shm"))
    }

    private func excludeFromIcloudBackup(_ fileURL: URL) {
        var url = fileURL
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try? url.setResourceValues(resourceValues)
    }

    private func loadAllFromSqlite() {
        guard let db else { return }
        bloom = [Bool](repeating: false, count: Self.bloomBits)
        tags.removeAll(keepingCapacity: true)
        set.removeAll(keepingCapacity: true)
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT tag FROM replay_tags ORDER BY inserted_at ASC", -1, &stmt, nil) == SQLITE_OK else {
            return
        }
        defer { sqlite3_finalize(stmt) }
        while sqlite3_step(stmt) == SQLITE_ROW {
            guard let ptr = sqlite3_column_blob(stmt, 0) else { continue }
            let len = Int(sqlite3_column_bytes(stmt, 0))
            let tag = Data(bytes: ptr, count: len)
            if set.insert(tag).inserted {
                tags.append(tag)
                bloomInsert(tag)
            }
        }
    }

    /// Returns true if a new row was inserted.
    private func persistInsert(_ tag: Data) -> Bool {
        guard let db else { return false }
        var stmt: OpaquePointer?
        let sql = "INSERT OR IGNORE INTO replay_tags (tag, inserted_at) VALUES (?, ?)"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return false }
        defer { sqlite3_finalize(stmt) }
        tag.withUnsafeBytes { raw in
            _ = sqlite3_bind_blob(stmt, 1, raw.baseAddress, Int32(tag.count), sqliteTransient)
        }
        sqlite3_bind_int64(stmt, 2, Int64(Date().timeIntervalSince1970 * 1000))
        guard sqlite3_step(stmt) == SQLITE_DONE else { return false }
        return sqlite3_changes(db) > 0
    }

    private func persistDeleteOldest(_ limit: Int) {
        guard let db, limit > 0 else { return }
        var stmt: OpaquePointer?
        let sql = "DELETE FROM replay_tags WHERE rowid IN (SELECT rowid FROM replay_tags ORDER BY inserted_at ASC, rowid ASC LIMIT ?)"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int(stmt, 1, Int32(limit))
        _ = sqlite3_step(stmt)
    }

    private func persistWipe() {
        guard let db else { return }
        _ = sqlite3_exec(db, "DELETE FROM replay_tags", nil, nil, nil)
    }
}

/// SQLITE_TRANSIENT: SQLite copies the blob; safe after the withUnsafeBytes scope ends.
private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
