// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import SQLite3

/// One hour of one program talking to one destination. Nothing else is ever saved:
/// no full commands, folders, open files, web addresses or packet contents.
public struct Visit: Equatable, Identifiable, Sendable {
    public var hour: Int
    public var app: String
    public var script: String
    public var destination: String
    public var site: String
    public var owner: String
    public var port: Int
    public var proto: String
    public var purpose: Purpose
    public var first: Double
    public var last: Double
    public var connections: Int
    public var received: Int64
    public var sent: Int64
    public var look: Bool
    public var id: String { [String(hour), app, script, destination, String(port), proto].joined(separator: "\u{1}") }
    /// "python3 · backup.py", so scripts that share an interpreter stay apart.
    public var who: String { script.isEmpty ? app : "\(app) · \(script)" }

    public init(hour: Int, app: String, script: String = "", destination: String, site: String, owner: String = "", port: Int, proto: String, purpose: Purpose, first: Double, last: Double, connections: Int, received: Int64, sent: Int64, look: Bool = false) {
        self.hour = hour; self.app = app; self.script = script; self.destination = destination; self.site = site; self.owner = owner; self.port = port; self.proto = proto
        self.purpose = purpose; self.first = first; self.last = last; self.connections = connections; self.received = received; self.sent = sent; self.look = look
    }

    init(_ c: Connection, now: Double) {
        var script = ""
        switch c.process?.script {
        case .file(let f): script = Secrets.text((f as NSString).lastPathComponent)
        case .module(let m): script = Secrets.text(m)
        default: break
        }
        self.init(hour: Int(now / 3600), app: Untrusted.clean(c.app.name, limit: 120), script: Untrusted.clean(script, limit: 120), destination: c.name.name, site: Site.of(c), owner: c.owner ?? "",
                  port: Int(c.key.remote.port), proto: c.key.proto.rawValue, purpose: c.assessment.purpose, first: now, last: now, connections: 0, received: 0, sent: 0, look: c.assessment.worthALook)
    }

    mutating func add(_ o: Visit) {
        first = min(first, o.first); last = max(last, o.last); connections += o.connections; received += o.received; sent += o.sent
        look = look || o.look
        if o.purpose != .unknown { purpose = o.purpose }
        if !o.owner.isEmpty { owner = o.owner }
    }
}

public struct StoreError: Error, LocalizedError { let text: String; public var errorDescription: String? { text } }

/// A small SQLite file only this user can read. Use from one queue.
public final class HistoryStore {
    private var db: OpaquePointer?
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    public let file: URL

    public init(file: URL) throws {
        self.file = file
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        // Created privately before SQLite opens it; its journal copies these permissions.
        let fd = open(file.path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw StoreError(text: "The history file could not be opened.") }
        fchmod(fd, 0o600); close(fd)
        guard sqlite3_open_v2(file.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, nil) == SQLITE_OK else { throw error() }
        sqlite3_busy_timeout(db, 2000)
        do {
            try run("PRAGMA secure_delete=ON"); try run("PRAGMA journal_mode=TRUNCATE"); try run("PRAGMA synchronous=NORMAL")
            try run("CREATE TABLE IF NOT EXISTS visits(hour INTEGER, app TEXT, script TEXT, destination TEXT, site TEXT, owner TEXT, port INTEGER, proto TEXT, purpose TEXT, first REAL, last REAL, connections INTEGER, received INTEGER, sent INTEGER, look INTEGER, PRIMARY KEY(hour, app, script, destination, port, proto)) WITHOUT ROWID")
            try run("CREATE TABLE IF NOT EXISTS known(who TEXT, site TEXT, first REAL, PRIMARY KEY(who, site)) WITHOUT ROWID")
        } catch { sqlite3_close(db); db = nil; throw error }
        var u = file, v = URLResourceValues()
        v.isExcludedFromBackup = true
        try? u.setResourceValues(v)
    }
    deinit { sqlite3_close(db) }

    private func error() -> StoreError { StoreError(text: "The history could not be used: \(db.map { String(cString: sqlite3_errmsg($0)) } ?? "not open")") }

    /// Every value is bound, never pasted into the SQL.
    @discardableResult
    func run(_ sql: String, _ values: [Any] = [], row: ((OpaquePointer) -> Void)? = nil) throws -> Int {
        var s: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &s, nil) == SQLITE_OK, let s else { throw error() }
        defer { sqlite3_finalize(s) }
        for (i, v) in values.enumerated() {
            let n = Int32(i + 1)
            switch v {
            case let v as Int: sqlite3_bind_int64(s, n, Int64(v))
            case let v as Int64: sqlite3_bind_int64(s, n, v)
            case let v as Double: sqlite3_bind_double(s, n, v)
            case let v as Bool: sqlite3_bind_int64(s, n, v ? 1 : 0)
            default: sqlite3_bind_text(s, n, "\(v)", -1, Self.transient)
            }
        }
        while true {
            switch sqlite3_step(s) {
            case SQLITE_ROW: row?(s)
            case SQLITE_DONE: return Int(sqlite3_changes(db))
            default: throw error()
            }
        }
    }

    private func together(_ work: () throws -> Void) throws {
        try run("BEGIN IMMEDIATE")
        do { try work(); try run("COMMIT") } catch { _ = try? run("ROLLBACK"); throw error }
    }

    public func add(_ visits: some Collection<Visit>, known: [(who: String, site: String, first: Double)] = []) throws {
        guard !visits.isEmpty || !known.isEmpty else { return }
        try together {
            for v in visits {
                try run("""
                    INSERT INTO visits VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET first=min(first,excluded.first), last=max(last,excluded.last),
                    connections=connections+excluded.connections, received=received+excluded.received, sent=sent+excluded.sent, look=max(look,excluded.look),
                    purpose=CASE excluded.purpose WHEN 'unknown' THEN purpose ELSE excluded.purpose END, owner=CASE excluded.owner WHEN '' THEN owner ELSE excluded.owner END
                    """, [v.hour, v.app, v.script, v.destination, v.site, v.owner, v.port, v.proto, v.purpose.rawValue, v.first, v.last, v.connections, v.received, v.sent, v.look ? 1 : 0])
            }
            for k in known { try run("INSERT OR IGNORE INTO known VALUES(?,?,?)", [k.who, k.site, k.first]) }
        }
    }

    public func knownPairs() throws -> Set<String> {
        var out = Set<String>()
        try run("SELECT who, site FROM known") { out.insert(Self.pair(Self.text($0, 0), Self.text($0, 1))) }
        return out
    }
    /// When saving began, or nil when nothing is known yet.
    func began() throws -> Double? {
        var t: Double?
        try run("SELECT min(first) FROM known") { if sqlite3_column_type($0, 0) != SQLITE_NULL { t = sqlite3_column_double($0, 0) } }
        return t
    }
    static func pair(_ who: String, _ site: String) -> String { who + "\u{1}" + site }

    /// Totals per program and destination since a time, newest first. `new` keeps only
    /// destinations the program first contacted in that period.
    public func totals(since: Double, until: Double = .greatestFiniteMagnitude, matching q: String = "", new: Bool = false, limit: Int = 2000) throws -> [Visit] {
        var sql = """
            SELECT max(hour), app, script, destination, site, max(owner), port, proto, max(CASE purpose WHEN 'unknown' THEN '' ELSE purpose END), min(first), max(last), sum(connections), sum(received), sum(sent), max(look)
            FROM visits v WHERE last >= ? AND first < ?
            """
        var values: [Any] = [since, min(until, 1e15)]
        if !q.isEmpty {
            let like = "%" + q.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "%", with: "\\%").replacingOccurrences(of: "_", with: "\\_") + "%"
            sql += " AND (" + ["app", "script", "destination", "owner"].map { "\($0) LIKE ? ESCAPE '\\'" }.joined(separator: " OR ") + ")"
            values += [like, like, like, like] as [Any]
        }
        if new { sql += " AND EXISTS(SELECT 1 FROM known k WHERE k.who = CASE v.script WHEN '' THEN v.app ELSE v.app || ' · ' || v.script END AND k.site = v.site AND k.first >= ? AND k.first < ?)"; values += [since, min(until, 1e15)] as [Any] }
        sql += " GROUP BY app, script, destination, port, proto ORDER BY max(last) DESC LIMIT ?"
        values.append(limit)
        var out: [Visit] = []
        try run(sql, values) { s in
            func int(_ i: Int32) -> Int64 { sqlite3_column_int64(s, i) }
            out.append(Visit(hour: Int(int(0)), app: Self.text(s, 1), script: Self.text(s, 2), destination: Self.text(s, 3), site: Self.text(s, 4), owner: Self.text(s, 5), port: Int(int(6)), proto: Self.text(s, 7),
                             purpose: Purpose(rawValue: Self.text(s, 8)) ?? .unknown, first: sqlite3_column_double(s, 9), last: sqlite3_column_double(s, 10), connections: Int(int(11)), received: int(12), sent: int(13), look: int(14) != 0))
        }
        return out
    }

    private static func text(_ s: OpaquePointer, _ i: Int32) -> String { sqlite3_column_text(s, i).map { String(cString: $0) } ?? "" }

    /// Removes whole hours older than the limit.
    @discardableResult
    public func prune(days: Int, now: Double) throws -> Int { try run("DELETE FROM visits WHERE hour < ?", [Int(now / 3600) - days * 24]) }

    /// Forgets everything, including which destinations were seen before.
    public func clear() throws {
        try run("DELETE FROM visits"); try run("DELETE FROM known"); try run("VACUUM")
    }
}
