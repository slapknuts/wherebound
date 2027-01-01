// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

final class HistoryTests: XCTestCase {
    var file: URL!
    override func setUp() { file = FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-h-\(UUID())/history.sqlite") }
    override func tearDown() { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
    let t0 = 1_800_000_000.0

    func visit(_ app: String = "curl", to d: String = "a.example.net", at t: Double, n: Int = 1, sent: Int64 = 10, purpose: Purpose = .unknown, script: String = "") -> Visit {
        Visit(hour: Int(t / 3600), app: app, script: script, destination: d, site: Site.of(d), port: 443, proto: "TCP", purpose: purpose, first: t, last: t, connections: n, received: 5, sent: sent)
    }
    func conn(_ name: String, _ source: NameSource = .tls, app: String = "curl", port: UInt16 = 1000, sent: UInt64 = 0, at t: Double, seen: Double? = nil, to a: String = "8.8.1.1", process: ProcessDetails? = nil) -> Connection {
        Connection(pid: 5, key: FlowKey(proto: .tcp, local: Endpoint(ip: ip("10.0.0.1"), port: port), remote: Endpoint(ip: ip(a), port: 443)), app: AppIdentity(name: app, bundlePath: nil, executablePath: "/x/" + app), process: process,
                   name: ResolvedName(name: name, source: source), bytesIn: 0, bytesOut: sent, firstSeen: t, lastSeen: seen ?? t)
    }

    func testTotalsSearchAndMerge() throws {
        let s = try HistoryStore(file: file)
        try s.add([visit(at: t0, sent: 10, purpose: .developer), visit("Mail", to: "imap.example.org", at: t0)])
        try s.add([visit(at: t0 + 60, n: 2, sent: 7)]); try s.add([visit(at: t0 + 7200, sent: 1)])
        let all = try s.totals(since: 0)
        XCTAssertEqual(all.map(\.app), ["curl", "Mail"], "newest first")
        XCTAssertEqual(all[0].connections, 4); XCTAssertEqual(all[0].sent, 18); XCTAssertEqual(all[0].first, t0); XCTAssertEqual(all[0].last, t0 + 7200)
        XCTAssertEqual(all[0].purpose, .developer, "a later Unknown does not erase it")
        XCTAssertEqual(try s.totals(since: t0 + 3600).map(\.sent), [1])
        XCTAssertEqual(try s.totals(since: 0, matching: "IMAP").count, 1)
        for q in ["%", "_", "'; DROP TABLE visits; --", "\\"] { XCTAssertEqual(try s.totals(since: 0, matching: q).count, 0, q) }
        XCTAssertEqual(try s.totals(since: 0).count, 2)
    }
    func testFileIsPrivateAndOutOfBackups() throws {
        let s = try HistoryStore(file: file); try s.add([visit(at: t0)])
        var st = stat(); stat(file.path, &st); XCTAssertEqual(st.st_mode & 0o777, 0o600)
        XCTAssertEqual(try URL(fileURLWithPath: file.path).resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path)
        _ = try HistoryStore(file: file); stat(file.path, &st); XCTAssertEqual(st.st_mode & 0o777, 0o600, "tightened again")
    }
    func testRetentionAndClear() throws {
        let s = try HistoryStore(file: file)
        try s.add([visit(to: "old.example.net", at: t0 - 31 * 86_400), visit(to: "edge.example.net", at: t0 - 29 * 86_400), visit(to: "secretplace.example.net", at: t0)], known: [("curl", "example.net", t0)])
        XCTAssertEqual(try s.prune(days: 30, now: t0), 1)
        XCTAssertEqual(Set(try s.totals(since: 0).map(\.destination)), ["edge.example.net", "secretplace.example.net"])
        try s.clear()
        XCTAssertEqual(try s.totals(since: 0).count, 0); XCTAssertEqual(try s.knownPairs(), [])
        XCTAssertNil(try Data(contentsOf: file).range(of: Data("secretplace".utf8)), "wiped from the file, not only unlinked")
    }
    func testLinkInPlaceOfFileIsRefused() throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        let other = file.deletingLastPathComponent().appendingPathComponent("other"); try Data("keep".utf8).write(to: other)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: other)
        XCTAssertThrowsError(try HistoryStore(file: file)); XCTAssertEqual(try String(contentsOf: other, encoding: .utf8), "keep")
    }

    func recorder(_ a: AlertSettings = AlertSettings(), keep: Bool = true) -> Recorder { let r = Recorder(file: file); r.configure(keep: keep, days: 3650, alerts: a); r.queue.sync {}; return r }
    func testRecorderCountsGrowthOnce() async throws {
        let r = recorder()
        r.take(live: [conn("a.example.net", sent: 100, at: t0)], ended: [], now: t0)
        r.take(live: [conn("a.example.net", sent: 100, at: t0)], ended: [], now: t0 + 2)
        r.take(live: [conn("a.example.net", sent: 250, at: t0)], ended: [], now: t0 + 4)
        r.take(live: [], ended: [conn("a.example.net", sent: 300, at: t0)], now: t0 + 6)
        r.take(live: [conn("a.example.net", port: 1001, sent: 5, at: t0 + 7)], ended: [], now: t0 + 8)
        r.flush(now: t0 + 9)
        let v = try HistoryStore(file: file).totals(since: 0)
        XCTAssertEqual(v.count, 1); XCTAssertEqual(v[0].sent, 305); XCTAssertEqual(v[0].connections, 2)
    }
    func testNothingPrivateIsSaved() throws {
        let p = ProcessDetails(key: ProcessKey(pid: 5, startSeconds: 1, startMicros: 0), path: "/opt/bin/python3", user: "sam", restricted: false, arguments: ["python3", "sync.py", "--token", "HIDDENTOKEN"], workingDirectory: "/Users/sam/secretfolder")
        let r = recorder()
        var c = conn("a.example.net", app: "python3", at: t0, process: p); c.http = HTTPInfo(method: "GET", host: "a.example.net", path: "/secretpath")
        r.take(live: [c, conn("nas.local", .none, port: 2, at: t0, to: "192.168.1.5"), conn("x", .none, port: 3, at: t0, to: "100.99.1.1")], ended: [], now: t0 + 20)
        r.flush(now: t0 + 20)
        let raw = try Data(contentsOf: file)
        for s in ["HIDDENTOKEN", "secretfolder", "secretpath", "/opt/bin", "192.168", "100.99", "--token"] { XCTAssertNil(raw.range(of: Data(s.utf8)), s) }
        XCTAssertEqual(try HistoryStore(file: file).totals(since: 0).map(\.who), ["python3 · sync.py"])
    }
    func testWaitsForAName() throws {
        let r = recorder()
        r.take(live: [conn("8.8.1.1", .none, at: t0)], ended: [], now: t0 + 1); r.take(live: [conn("a.example.net", at: t0)], ended: [], now: t0 + 3); r.flush(now: t0 + 4)
        XCTAssertEqual(try HistoryStore(file: file).totals(since: 0).map(\.destination), ["a.example.net"])
    }
    func testOffWritesNothing() {
        let r = recorder(keep: false)
        r.take(live: [conn("a.example.net", at: t0)], ended: [], now: t0); r.finish()
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
    }
    func testAlertsAfterLearningAndAcrossRestart() throws {
        var a = AlertSettings(); a.on = true; a.learnUntil = Date(timeIntervalSince1970: t0 + 100)
        var said: [AlertMessage] = []
        var r = recorder(a); r.onAlert = { said.append($0) }
        r.take(live: [conn("cdn.example.net", at: t0)], ended: [], now: t0)
        r.take(live: [conn("www.example.net", port: 2, at: t0 + 200)], ended: [], now: t0 + 200)
        r.take(live: [], ended: [], now: t0 + 260); XCTAssertEqual(said, [], "same site, learned quietly")
        r.take(live: [conn("new.example.org", port: 3, at: t0 + 300)], ended: [], now: t0 + 300)
        r.take(live: [], ended: [], now: t0 + 310); XCTAssertEqual(said, [], "waits for the burst to settle")
        r.take(live: [], ended: [], now: t0 + 321); XCTAssertEqual(said.map(\.title), ["curl contacted a new place"])
        r.flush(now: t0 + 322)
        r = recorder(a); r.onAlert = { said.append($0) }
        r.take(live: [conn("new.example.org", port: 4, at: t0 + 400)], ended: [], now: t0 + 400); r.take(live: [], ended: [], now: t0 + 430)
        XCTAssertEqual(said.count, 1, "remembered after a restart")
        let fresh = try HistoryStore(file: file).totals(since: t0 + 250, new: true); XCTAssertEqual(fresh.map(\.destination), ["new.example.org"])
    }
}

final class AlertDeskTests: XCTestCase {
    var on: AlertSettings { var s = AlertSettings(); s.on = true; return s }
    let t = Date(timeIntervalSince1970: 1_800_000_000)
    func c(_ app: String, _ site: String) -> FirstContact { FirstContact(app: app, who: app, site: site) }
    func run(_ cs: [FirstContact], _ s: AlertSettings) -> AlertMessage? { var d = AlertDesk(); cs.forEach { d.add($0, settings: s, now: t) }; return d.due(settings: s, now: t + 21) }

    func testBatching() {
        XCTAssertNil(run([], on)); XCTAssertNil(run([c("a", "x")], AlertSettings()), "off by default")
        XCTAssertEqual(run([c("curl", "x.org"), c("curl", "y.org"), c("curl", "x.org")], on)?.title, "curl contacted 2 new places")
        let m = run((0..<6).map { c("app\($0 % 2)", "s\($0).org") }, on)
        XCTAssertEqual(m?.title, "2 apps contacted 6 new places"); XCTAssertEqual(m?.body, "app0, app1. Nothing was stopped.")
    }
    func testMuting() {
        var s = on; XCTAssertNil(run([c("Firefox", "x.org")], s)); s.muteBrowsers = false; XCTAssertNotNil(run([c("Firefox", "x.org")], s))
        s.muted = ["curl"]; XCTAssertNil(run([c("curl", "x.org")], s))
    }
    func testDailyCapResetsNextDay() {
        var s = on; s.dailyCap = 2
        var d = AlertDesk(), said = 0, now = Calendar.current.startOfDay(for: t) + 3600, last = ""
        func round(_ i: Int) { d.add(c("curl", "s\(i).org"), settings: s, now: now); now += 30; if let m = d.due(settings: s, now: now) { said += 1; last = m.body } }
        for i in 0..<5 { round(i) }
        XCTAssertEqual(said, 2); XCTAssertTrue(last.contains("last alert for today"))
        now += 86_400; round(9); XCTAssertEqual(said, 3)
    }
    func testNeverClaimsABlock() { for m in [run([c("a", "x")], on), run([c("a", "x"), c("b", "y")], on)] { XCTAssertTrue(m!.body.lowercased().contains("not stopped") || m!.body.contains("Nothing was stopped")) } }
    func testSites() {
        for (n, s) in [("a.b.example.com", "example.com"), ("x.example.co.uk", "example.co.uk"), ("me.github.io", "me.github.io"), ("a.me.github.io", "me.github.io"), ("github.io", "github.io"), ("localhost", "localhost"), ("x.y.blob.core.windows.net", "y.blob.core.windows.net")] { XCTAssertEqual(Site.of(n), s) }
    }
}

final class TimedBlockTests: XCTestCase {
    var dir: URL!
    override func setUp() { dir = FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-\(UUID())") }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }
    final class Spy: Blocker { var got: [[String]] = [], fail = false; func deliver(_ e: [BlockEntry], imported: [String]) throws { if fail { throw CocoaError(.fileWriteUnknown) }; got.append(e.map(\.target.description)) }; func status() -> EngineStatus { .active } }
    func engine(_ b: Blocker) throws -> ListEngine { try ListEngine(directory: dir, blocker: b) }
    func block(_ e: ListEngine, _ n: String, _ l: BlockLength = .forever) throws { try e.block(.name(n), addresses: [], apps: [], confirmed: false, length: l) }

    func testExpiryIncludingWhileClosed() throws {
        let spy = Spy(); var e = try engine(spy); let now = Date()
        try block(e, "keep.example.net"); try block(e, "hour.example.net", .hours(1, from: now)); try block(e, "boot.example.net", .restart("A")); try block(e, "old.example.net", .until(now - 5))
        XCTAssertEqual(try e.removeExpired(now: now, boot: "A").map(\.target.description), ["old.example.net"])
        XCTAssertEqual(try e.removeExpired(now: now, boot: "A"), [])
        e = try engine(spy) // closed and opened again, two hours and a restart later
        XCTAssertEqual(Set(try e.removeExpired(now: now + 7200, boot: "B").map(\.target.description)), ["hour.example.net", "boot.example.net"])
        XCTAssertEqual(spy.got.last, ["keep.example.net"]); XCTAssertEqual(e.entries.count, 1)
    }
    func testFailedRemovalIsTriedAgain() throws {
        let spy = Spy(), e = try engine(spy), now = Date()
        try block(e, "a.example.net", .until(now)); spy.fail = true
        XCTAssertThrowsError(try e.removeExpired(now: now + 1)); spy.fail = false
        _ = try e.removeExpired(now: now + 2); XCTAssertEqual(spy.got.last, [], "the blocker is told later")
        let n = spy.got.count; _ = try e.removeExpired(now: now + 3); XCTAssertEqual(spy.got.count, n)
    }
    func testChangeLengthAndUndo() throws {
        let e = try engine(Spy())
        try block(e, "a.example.net"); let before = e.entries[0]
        try block(e, "a.example.net", .hours(1)); XCTAssertTrue(e.entries[0].isTimed)
        try e.restore(before.target, to: before); XCTAssertEqual(e.entries, [before])
        try e.restore(before.target, to: nil); XCTAssertEqual(e.entries, [])
        try block(e, "a.example.net", .restart("A")); try block(e, "a.example.net"); XCTAssertFalse(e.entries[0].isTimed)
    }
    func testSameChecksForTimedBlocks() throws {
        let e = try engine(Spy())
        XCTAssertThrowsError(try block(e, "nas.local", .hours(1))); XCTAssertThrowsError(try block(e, "www.apple.com", .hours(1)))
    }
    func testOldFileStillLoads() throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data(#"{"entries":[{"target":{"name":{"_0":"a.example.net"}},"addresses":[],"created":0,"confirmedCritical":false}],"imported":[]}"#.utf8).write(to: dir.appendingPathComponent("blocks.json"))
        let e = try engine(Spy()); XCTAssertNil(e.problem); XCTAssertEqual(e.entries.map(\.isTimed), [false])
    }
    func testLengths() {
        var cal = Calendar(identifier: .gregorian); cal.timeZone = TimeZone(identifier: "America/Chicago")!
        let late = cal.date(from: DateComponents(year: 2027, month: 3, day: 13, hour: 23, minute: 30))!
        XCTAssertEqual(BlockLength.tomorrow(from: late, calendar: cal), .until(cal.date(from: DateComponents(year: 2027, month: 3, day: 14))!))
        XCTAssertNotEqual(Boot.session, "unknown")
    }
}
