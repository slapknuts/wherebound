// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

private func temp() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-\(UUID())") }

final class SignerTests: XCTestCase {
    var dir = temp()
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }
    func sig(_ signer: String, _ s: Signing) -> Signature { Signature(signing: s, signer: signer, notarized: false) }

    func testSignerChange() {
        let file = dir.appendingPathComponent("signers.json"), path = "/Applications/Sample.app/Contents/MacOS/Sample"
        let a = sig("team:AAA", .developer("First Ltd")), b = sig("team:BBB", .developer("Second Ltd"))
        var l = SignerLedger(file: file)
        XCTAssertNil(l.check(path, app: "Sample", a), "first sight"); XCTAssertNil(l.check(path, app: "Sample", a), "an update by the same developer")
        let said = l.check(path, app: "Sample", b)
        XCTAssertEqual(said, "It used to be signed by First Ltd. Now: Second Ltd")
        l = SignerLedger(file: file)
        XCTAssertNotNil(l.check(path, app: "Sample", b), "still said after a restart")
        XCTAssertNil(l.check(path, app: "Sample", a), "the old signer is back")
        _ = l.check(path, app: "Sample", b); l.accept(path); XCTAssertNil(l.check(path, app: "Sample", b))
        XCTAssertNotNil(l.check(path, app: "Sample", sig("unsigned", .unsigned)), "losing its signature counts")
    }
    func testGainingASignatureIsFine() {
        let l = SignerLedger(file: dir.appendingPathComponent("s.json"))
        XCTAssertNil(l.check("/opt/x", app: "x", sig("adhoc", .adhoc))); XCTAssertNil(l.check("/opt/x", app: "x", sig("adhoc", .adhoc)))
        XCTAssertNil(l.check("/opt/x", app: "x", sig("team:A", .developer("A")))); XCTAssertNotNil(l.check("/opt/x", app: "x", sig("adhoc", .adhoc)))
    }
    func testNoPathInFile() throws {
        let f = dir.appendingPathComponent("s.json"), l = SignerLedger(file: f)
        _ = l.check("/Users/sam/secretfolder/tool", app: "tool", sig("adhoc", .adhoc))
        XCTAssertNil(try Data(contentsOf: f).range(of: Data("secretfolder".utf8)))
        var st = stat(); stat(f.path, &st); XCTAssertEqual(st.st_mode & 0o777, 0o600)
    }
    func testChangeIsWorthALook() {
        var f = Facts(ip: IPAddress("8.8.8.8")!, port: 443); f.destination = "www.example.com"; f.nameSource = .tls; f.signing = .developer("B"); f.wire = .tls
        XCTAssertFalse(PurposeEngine.standard.assess(f).worthALook)
        f.signerChange = "It used to be signed by A. Now: B"; XCTAssertTrue(PurposeEngine.standard.assess(f).worthALook)
    }
    func testRealSignatures() { XCTAssertEqual(Signature.read("/usr/bin/curl"), Signature(signing: .apple, signer: "apple", notarized: false)) }
}

final class ReportTests: XCTestCase {
    func v(_ app: String, _ to: String, _ p: Purpose = .web, n: Int = 1, sent: Int64 = 0, script: String = "", look: Bool = false, at: Double = 1_800_000_000) -> Visit {
        Visit(hour: Int(at / 3600), app: app, script: script, destination: to, site: Site.of(to), port: 443, proto: "TCP", purpose: p, first: at, last: at, connections: n, received: 1, sent: sent, look: look)
    }
    func testSections() {
        let all = [v("A", "x.ads.org", .ads, n: 3), v("B", "y.ads.org", .telemetry, n: 4), v("A", "up.example.net", sent: 5_000_000), v("A", "up2.example.net", sent: 1_000_000), v("py", "z.org", sent: 999_999, script: "s.py", look: true)]
        let r = PrivacyReport(from: .distantPast, to: .distantFuture, visits: all, new: [all[0], all[1], all[4]])
        XCTAssertEqual(r.trackers, [.init(title: "ads.org", detail: "A, B", amount: 7)])
        XCTAssertEqual(r.uploads, [.init(title: "A", detail: "example.net", amount: 6_000_000)], "one site together, small ones left out")
        XCTAssertEqual(r.newCount, 3); XCTAssertEqual(r.look.map(\.title), ["py · s.py"]); XCTAssertEqual(r.connections, 10)
        XCTAssertTrue(PrivacyReport(from: .distantPast, to: .now, visits: [], new: []).isEmpty)
    }
    func testTextCannotFormat() {
        let r = PrivacyReport(from: .distantPast, to: .now, visits: [v("[a](http://x)", "b.org", look: true)], new: [])
        XCTAssertFalse(r.text().contains("[a](")); XCTAssertTrue(r.text().contains("\\[a\\]"))
    }
    func testWeekBounds() throws {
        let dir = temp(); defer { try? FileManager.default.removeItem(at: dir) }
        let s = try HistoryStore(file: dir.appendingPathComponent("h.sqlite")), t = 1_800_000_000.0, day = 86_400.0
        try s.add([v("A", "now.org", at: t - day), v("A", "before.org", at: t - 10 * day)], known: [("A", "now.org", t - day), ("A", "before.org", t - 10 * day)])
        func r(_ a: Double, _ b: Double) throws -> PrivacyReport { try s.report(from: Date(timeIntervalSince1970: t - a * day), to: Date(timeIntervalSince1970: t - b * day)) }
        let this = try r(7, 0), last = try r(14, 7)
        XCTAssertEqual(this.sites, 1); XCTAssertEqual(this.new.map(\.detail), ["now.org"]); XCTAssertFalse(this.firstWeek)
        XCTAssertEqual(last.new.map(\.detail), ["before.org"]); XCTAssertTrue(last.firstWeek)
    }
}

final class ProfileTests: XCTestCase {
    var dir = temp()
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }
    final class Spy: Blocker { var got: [[String]] = [], fail = false; func deliver(_ e: [BlockEntry], imported: [String]) throws { if fail { throw CocoaError(.fileWriteUnknown) }; got.append(e.map(\.target.description)) }; func status() -> EngineStatus { .active } }

    func testBlocksPerProfile() throws {
        let spy = Spy(), e = try ListEngine(directory: dir, blocker: spy, profile: "home")
        try e.block(.name("all.example.net"), addresses: [], apps: [], confirmed: false)
        try e.block(.name("home.example.net"), addresses: [], apps: [], confirmed: false, onlyIn: "home")
        try e.switchProfile("out"); XCTAssertEqual(spy.got.last, ["all.example.net"]); XCTAssertEqual(e.entries.count, 2, "nothing is lost")
        try e.block(.name("home.example.net"), addresses: [], apps: [], confirmed: false, onlyIn: "out"); XCTAssertEqual(e.entries[1].profiles, ["home", "out"])
        try e.setLength(.name("home.example.net"), .hours(1)); XCTAssertEqual(e.entries[1].profiles, ["home", "out"], "a new length keeps the profiles"); XCTAssertTrue(e.entries[1].isTimed)
        try e.setProfiles(.name("home.example.net"), ["home"]); XCTAssertEqual(spy.got.last, ["all.example.net"])
        try e.block(.name("all.example.net"), addresses: [], apps: [], confirmed: false, onlyIn: "out"); XCTAssertNil(e.entries[0].profiles, "never narrowed by blocking again")
        let again = try ListEngine(directory: dir, blocker: spy, profile: "home"); try again.redeliver(); XCTAssertEqual(spy.got.last?.count, 2)
    }
    func testFailedSwitchStays() throws {
        let spy = Spy(), e = try ListEngine(directory: dir, blocker: spy, profile: "a")
        try e.block(.name("a.example.net"), addresses: [], apps: [], confirmed: false, onlyIn: "a"); spy.fail = true
        XCTAssertThrowsError(try e.switchProfile("b")); XCTAssertEqual(e.profile, "a"); spy.fail = false
        _ = try e.removeExpired(); XCTAssertEqual(spy.got.last, ["a.example.net"])
    }
    func testNetworkMoves() throws {
        let f = dir.appendingPathComponent("p.json")
        var s = ProfileStore(file: f); XCTAssertEqual(s.see("n1"), .stay, "one profile: nothing to ask")
        try s.put(Profile(id: "out", name: "Out")); try s.assign("n1", to: "default"); try s.assign("n2", to: "out")
        XCTAssertEqual(s.see("n2"), .use("out")); try s.activate("out")
        try s.activate("default"); XCTAssertEqual(s.see("n2"), .stay, "a choice by hand holds"); XCTAssertEqual(s.see(nil), .stay); XCTAssertEqual(s.see("n2"), .stay, "also after sleep")
        XCTAssertEqual(s.see("n3"), .offer("n3")); XCTAssertEqual(s.active.id, "default", "unknown networks never switch")
        try s.assign("n2", to: "default"); XCTAssertEqual(s.profiles.map(\.networks), [["n1", "n2"], []])
        try s.remove("default"); XCTAssertEqual(s.profiles.count, 2, "the active one stays")
        let key = s.key; s = ProfileStore(file: f); XCTAssertEqual(s.key, key); XCTAssertEqual(s.active.id, "default")
        try s.remove("out"); XCTAssertEqual(s.profiles.map(\.id), ["default"])
    }
    func testUnreadableFileIsKept() throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let f = dir.appendingPathComponent("p.json"); try Data("broken".utf8).write(to: f)
        _ = ProfileStore(file: f); let left = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        XCTAssertEqual(left.count, 1); XCTAssertTrue(left[0].contains("unreadable"))
    }
    func testNetworkHash() {
        let k = Data(repeating: 1, count: 32), a = "IPv4.Router=192.168.1.1;IPv4.RouterHardwareAddress=00:00:5e:00:53:01"
        let h = NetworkID.hash(a, key: k); XCTAssertEqual(h?.count, 64); XCTAssertEqual(NetworkID.hash("IPv4.Router=10.0.0.1;IPv4.RouterHardwareAddress=00:00:5E:00:53:01", key: k), h)
        XCTAssertNotEqual(NetworkID.hash(a, key: Data(repeating: 2, count: 32)), h); XCTAssertNil(NetworkID.hash("IPv4.Router=192.168.1.1", key: k)); XCTAssertNil(NetworkID.hash("VPN.RemoteAddress=x", key: k))
    }
    func testAlertLevels() {
        var s = AlertSettings(); s.on = true; let t = Date(timeIntervalSince1970: 1_800_000_000)
        func say(_ c: FirstContact) -> String? { var d = AlertDesk(); d.add(c, settings: s, now: t); return d.due(settings: s, now: t + 30)?.title }
        let new = FirstContact(app: "a", who: "a", site: "x.org"), odd = FirstContact(app: "a", who: "a", site: "x.org", look: true, new: false)
        XCTAssertNotNil(say(new)); XCTAssertNil(say(odd))
        s.level = .worthALook; XCTAssertNil(say(new)); XCTAssertEqual(say(odd), "a has a connection worth a look")
        s.level = .nothing; XCTAssertNil(say(new)); XCTAssertNil(say(odd))
    }
}

final class AegidaTests: XCTestCase {
    final class Stub: URLProtocol {
        static var requests: [(URLRequest, Data)] = [], answer: (Int, String) = (200, "{}")
        override class func canInit(with r: URLRequest) -> Bool { true }
        override class func canonicalRequest(for r: URLRequest) -> URLRequest { r }
        override func stopLoading() {}
        override func startLoading() {
            var d = Data()
            if let s = request.httpBodyStream { s.open(); var b = [UInt8](repeating: 0, count: 65_536); while case let n = s.read(&b, maxLength: b.count), n > 0 { d.append(contentsOf: b[0..<n]) } }
            Self.requests.append((request, d))
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: Self.answer.0, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(Self.answer.1.utf8)); client?.urlProtocolDidFinishLoading(self)
        }
    }
    func link(_ a: String = "https://console.example:8766") throws -> AegidaLink { let c = URLSessionConfiguration.ephemeral; c.protocolClasses = [Stub.self]; return try AegidaLink(.init(address: a), configuration: c) }

    func testOnlyHTTPS() { for a in ["http://console.example", "", "https://u:p@console.example", "https://console.example/x?y", "ftp://x"] { XCTAssertThrowsError(try link(a), a) } }
    func testEnrollAndSend() async throws {
        Stub.requests = []; Stub.answer = (200, #"{"agent_id":"a","token":"T","sign_key":"K"}"#)
        let l = try link(), t = try await l.enroll(code: " code\n"); XCTAssertEqual(t, "T")
        try await l.send([AegidaLink.example], token: t)
        let (r, body) = Stub.requests[1]; XCTAssertEqual(r.url?.path, "/api/agent/report"); XCTAssertEqual(r.value(forHTTPHeaderField: "Authorization"), "Bearer T")
        let f = try XCTUnwrap(((JSONSerialization.jsonObject(with: body) as? [String: Any])?["findings"] as? [[String: Any]])?.first)
        XCTAssertEqual(Set((f["evidence"] as! [String: Any]).keys), ["app", "script", "destination", "owner", "port", "protocol", "likely_purpose", "connections", "bytes_received", "bytes_sent", "first_seen", "last_seen"], "saved-history fields only")
        XCTAssertNil(f["action"], "never suggests an action")
        Stub.answer = (401, "{}"); do { try await l.send([AegidaLink.example], token: t); XCTFail() } catch { XCTAssertEqual(error as? AegidaLink.Failure, .signedOut) }
        Stub.answer = (403, "{}"); do { _ = try await l.enroll(code: "x"); XCTFail() } catch { XCTAssertEqual(error as? AegidaLink.Failure, .badCode) }
    }
    func testOnlyOddPublicItems() {
        func c(_ look: Bool, local: Bool, port: UInt16) -> Connection {
            var c = Connection(pid: 1, key: FlowKey(proto: .tcp, local: Endpoint(ip: ip("10.0.0.1"), port: port), remote: Endpoint(ip: ip("8.8.1.1"), port: 443)), app: AppIdentity(name: "x", bundlePath: nil, executablePath: nil), process: nil, name: ResolvedName(name: "a.example.net", source: .tls), bytesIn: 1, bytesOut: 2, firstSeen: 1, lastSeen: 2, isLocal: local)
            if look { var f = Facts(ip: ip("8.8.1.1"), port: 443); f.signerChange = "x"; c.assessment = PurposeEngine.standard.assess(f) }
            return c
        }
        let items = AegidaLink.items([c(true, local: false, port: 1), c(true, local: false, port: 2), c(false, local: false, port: 3), c(true, local: true, port: 4)], now: 5)
        XCTAssertEqual(items.count, 1); XCTAssertEqual(items[0].connections, 2); XCTAssertEqual(items[0].sent, 4)
    }
    /// Runs only against a throwaway console: AEGIDA_TEST_URL and AEGIDA_TEST_CODE.
    func testRealConsole() async throws {
        let e = ProcessInfo.processInfo.environment
        guard let url = e["AEGIDA_TEST_URL"], let code = e["AEGIDA_TEST_CODE"] else { throw XCTSkip("no console given") }
        var s = AegidaLink.Settings(address: url, name: "wherebound-test")
        do { _ = try await AegidaLink(s).enroll(code: code); XCTFail("an unknown certificate must stop it") } catch AegidaLink.Failure.certificate(let f) { s.fingerprint = f }
        let l = try AegidaLink(s), token = try await l.enroll(code: code)
        try await l.send([AegidaLink.example], token: token); try await l.send([AegidaLink.example], token: token)
        do { try await l.send([], token: "wrong"); XCTFail() } catch { XCTAssertEqual(error as? AegidaLink.Failure, .signedOut) }
    }
}
