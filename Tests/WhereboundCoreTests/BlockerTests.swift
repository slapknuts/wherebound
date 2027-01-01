// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

/// A made-up Pi-hole. Nothing leaves the test.
final class FakePiHole: URLProtocol {
    struct Server { var password = "app-pw", totp = false, domains: [String: String] = [:], calls: [String] = [], sessions = 0, redirect = false, down = false, failAdd = false }
    static let lock = NSLock()
    nonisolated(unsafe) static var server = Server()
    static func client(_ s: PiHoleClient.Settings) throws -> PiHoleClient {
        let c = URLSessionConfiguration.ephemeral; c.protocolClasses = [FakePiHole.self]
        return try PiHoleClient(s, configuration: c)
    }
    override class func canInit(with r: URLRequest) -> Bool { true }
    override class func canonicalRequest(for r: URLRequest) -> URLRequest { r }
    override func stopLoading() {}
    override func startLoading() {
        var body = Data()
        if let s = request.httpBodyStream { s.open(); var b = [UInt8](repeating: 0, count: 4096); while case let n = s.read(&b, maxLength: 4096), n > 0 { body.append(contentsOf: b[..<n]) } }
        let json = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:]
        let (code, out): (Int, Any) = Self.lock.withLock {
            let m = request.httpMethod!, path = request.url!.path, signed = request.value(forHTTPHeaderField: "X-FTL-SID") == "sid1"
            Self.server.calls.append("\(m) \(path)")
            func session(_ ok: Bool) -> [String: Any] { ["session": ["valid": ok, "totp": Self.server.totp, "sid": ok ? "sid1" : NSNull(), "validity": ok ? 300 : -1] as [String: Any]] }
            switch (m, path) {
            case ("GET", "/api/auth"): return (401, session(false))
            case ("POST", "/api/auth"):
                let ok = json["password"] as? String == Self.server.password
                if ok { Self.server.sessions += 1 }
                return (ok ? 200 : 401, session(ok))
            case ("DELETE", "/api/auth"): Self.server.sessions -= 1; return (204, [:])
            case _ where !signed: return (401, [:])
            case ("GET", "/api/domains/deny/exact"): return (200, ["domains": Self.server.domains.map { ["domain": $0.key, "comment": $0.value.isEmpty ? NSNull() : $0.value as Any] }])
            case ("POST", "/api/domains/deny/exact"):
                let d = json["domain"] as! String
                if Self.server.failAdd { return (400, ["error": ["message": "no space"]]) }
                Self.server.domains[d] = json["comment"] as? String ?? ""
                return (201, ["processed": ["success": [["item": d]], "errors": []]])
            case ("DELETE", _): Self.server.domains[request.url!.lastPathComponent] = nil; return (204, [:])
            default: return (404, [:])
            }
        }
        if Self.lock.withLock({ Self.server.down }) { client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost)); return }
        if Self.lock.withLock({ Self.server.redirect }) {
            let r = HTTPURLResponse(url: request.url!, statusCode: 307, httpVersion: nil, headerFields: ["Location": "https://elsewhere.example/api/auth"])!
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: URL(string: "https://elsewhere.example/api/auth")!), redirectResponse: r)
            client?.urlProtocol(self, didReceive: r, cacheStoragePolicy: .notAllowed); client?.urlProtocolDidFinishLoading(self)
            return
        }
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        if code != 204 { client?.urlProtocol(self, didLoad: try! JSONSerialization.data(withJSONObject: out)) }
        client?.urlProtocolDidFinishLoading(self)
    }
}

final class PiHoleTests: XCTestCase {
    override func setUp() { FakePiHole.lock.withLock { FakePiHole.server = .init() } }
    let settings = PiHoleClient.Settings(address: "https://pi.hole", mac: "AAAA1111")
    var server: FakePiHole.Server { FakePiHole.lock.withLock { FakePiHole.server } }
    func entry(_ n: String) -> BlockEntry { BlockEntry(target: .name(n), addresses: ["93.184.216.34"], created: Date(), confirmedCritical: false) }
    func blocker(_ pw: String? = "app-pw") -> PiHoleBlocker { PiHoleBlocker(settings, password: { pw }, make: FakePiHole.client) }

    func testAddsAndRemovesOnlyItsOwn() async {
        FakePiHole.lock.withLock { FakePiHole.server.domains = ["mine.example": "", "kept.example": "family", "other.example": "Added by Wherebound (BBBB2222)", "old.example": "Added by Outbound (AAAA1111)"] }
        let b = blocker()
        b.deliver([entry("ads.example.net"), entry("mine.example")], imported: [])
        await b.settle()
        XCTAssertEqual(b.status(), .active)
        XCTAssertEqual(server.domains, ["mine.example": "", "kept.example": "family", "other.example": "Added by Wherebound (BBBB2222)", "ads.example.net": "Added by Wherebound (AAAA1111)"])
        b.deliver([], imported: []); await b.settle()
        XCTAssertEqual(server.domains.keys.sorted(), ["kept.example", "mine.example", "other.example"])
        XCTAssertEqual(server.sessions, 0, "signed out each time")
    }
    func testAddressesAreNeverSent() async {
        let b = blocker()
        XCTAssertNotNil(b.refusal(.ip("93.184.216.34"))); XCTAssertNil(b.refusal(.name("a.example")))
        b.deliver([BlockEntry(target: .ip("93.184.216.34"), addresses: [], created: Date(), confirmedCritical: false)], imported: ["8.8.8.8", "x.example.net"]); await b.settle()
        XCTAssertEqual(Array(server.domains.keys), ["x.example.net"])
    }
    func testProblemsAreReported() async {
        func status(_ b: PiHoleBlocker) async -> EngineStatus { b.deliver([entry("a.example.net")], imported: []); await b.settle(); return b.status() }
        func waiting(_ f: PiHoleClient.Failure) -> EngineStatus { .waiting(f.localizedDescription) }
        var s = await status(blocker("wrong")); XCTAssertEqual(s, waiting(.wrongPassword))
        s = await status(blocker(nil)); XCTAssertEqual(s, waiting(.wrongPassword))
        FakePiHole.lock.withLock { FakePiHole.server.totp = true }
        s = await status(blocker("wrong")); XCTAssertEqual(s, waiting(.needsAppPassword))
        FakePiHole.lock.withLock { FakePiHole.server = .init(failAdd: true) }
        s = await status(blocker()); XCTAssertEqual(s, waiting(.refused("no space")))
        XCTAssertEqual(server.sessions, 0, "signed out after a failure too")
        FakePiHole.lock.withLock { FakePiHole.server = .init(down: true) }
        let b = blocker(); s = await status(b); XCTAssertEqual(s, waiting(.unreachable))
        FakePiHole.lock.withLock { FakePiHole.server.down = false }
        b.retryIfUnreachable(); await b.settle(); XCTAssertEqual(b.status(), .active)
        let n = server.calls.count; b.retryIfUnreachable(); await b.settle(); XCTAssertEqual(server.calls.count, n, "nothing to retry")
    }
    func testRedirectIsNotFollowedAndPasswordNotSent() async throws {
        FakePiHole.lock.withLock { FakePiHole.server.redirect = true }
        let c = try FakePiHole.client(settings)
        do { try await c.check(password: "app-pw"); XCTFail() } catch { XCTAssertEqual(error as? PiHoleClient.Failure, .notPiHole) }
        XCTAssertFalse(server.calls.contains { $0.hasPrefix("POST") })
    }
    func testAddresses() {
        func base(_ a: String, http: Bool = false) -> String? { try? PiHoleClient.base(.init(address: a, allowHTTP: http)).absoluteString }
        XCTAssertEqual(base("pi.hole"), "https://pi.hole"); XCTAssertEqual(base("https://192.168.1.5:8443/admin/"), "https://192.168.1.5:8443"); XCTAssertEqual(base("http://192.168.1.5", http: true), "http://192.168.1.5")
        for bad in ["", "ftp://a", "https://u:p@pi.hole", "https://pi.hole/x", "https://pi.hole?a=b", "http://pi.hole"] { XCTAssertNil(base(bad), bad) }
        XCTAssertNil(base("http://example.com", http: true), "never unencrypted over the internet"); XCTAssertNil(base("http://8.8.8.8", http: true))
    }
}

final class BlockerChoiceTests: XCTestCase {
    var dir: URL!
    override func setUp() { dir = FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-\(UUID())") }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    func testSwitchingKeepsBlocksAndClearsTheOldOne() throws {
        let lulu = try LuLuBlocker(directory: dir) { .active }, e = try ListEngine(directory: dir, blocker: lulu)
        try e.block(.name("a.example.net"), addresses: [], apps: [], confirmed: false)
        func listed() throws -> Bool { try String(contentsOf: lulu.listFile, encoding: .utf8).contains("a.example.net") }
        XCTAssertTrue(try listed())
        try e.use(ViewOnly())
        XCTAssertFalse(try listed()); XCTAssertEqual(e.entries.count, 1); XCTAssertNotEqual(e.status(), .active)
        XCTAssertThrowsError(try e.block(.name("b.example.net"), addresses: [], apps: [], confirmed: false))
        XCTAssertEqual(try ListEngine(directory: dir, blocker: ViewOnly()).entries.count, 1, "kept after a restart")
        try e.use(lulu); XCTAssertTrue(try listed())
    }
    final class Broken: Blocker { func deliver(_ e: [BlockEntry], imported: [String]) throws { throw CocoaError(.fileWriteNoPermission) }; func status() -> EngineStatus { .active } }
    func testFailedSwitchChangesNothing() throws {
        let lulu = try LuLuBlocker(directory: dir) { .active }, e = try ListEngine(directory: dir, blocker: lulu)
        try e.block(.name("a.example.net"), addresses: [], apps: [], confirmed: false)
        XCTAssertThrowsError(try e.use(Broken()))
        XCTAssertTrue(e.blocker === lulu); XCTAssertTrue(try String(contentsOf: lulu.listFile, encoding: .utf8).contains("a.example.net"))
    }
    func testLittleSnitchFile() throws {
        let d = try LittleSnitchExport.rules([BlockEntry(target: .name("a.example.net"), addresses: ["93.184.216.34"], created: Date(), confirmedCritical: false),
                                              BlockEntry(target: .ip("93.184.216.35"), addresses: [], created: Date(), confirmedCritical: false)], imported: ["a.example.net", "10.0.0.1"])
        let o = try XCTUnwrap(JSONSerialization.jsonObject(with: d) as? [String: Any])
        XCTAssertEqual(Set(o.keys), ["name", "description", "denied-remote-hosts", "denied-remote-addresses"])
        XCTAssertEqual(o["denied-remote-hosts"] as? [String], ["a.example.net"]); XCTAssertEqual(o["denied-remote-addresses"] as? [String], ["93.184.216.35"])
    }
    func testDetection() {
        let text = """
        enabled\tactive\tteamID\tbundleID (version)\tname\t[state]
        *\t*\tAAAAAAAAAA\tat.obdev.littlesnitch.networkextension (5.7/1)\tLittle Snitch Network Extension\t[activated enabled]
        *\t*\tAAAAAAAAAA\tcom.objective-see.lulu.extension (4.5/4.5)\tLuLu\t[activated enabled]
        \t\tAAAAAAAAAA\tcom.adguard.mac.adguard.network-extension (2/2)\tAdGuard\t[terminated waiting to uninstall on reboot]
        """
        let ids = Detector.activeExtensions(text)
        XCTAssertEqual(ids, ["at.obdev.littlesnitch.networkextension", "com.objective-see.lulu.extension"])
        let f = Detector.find(extensions: ids) { ["LuLu.app", "Malwarebytes.app"].contains($0) }
        XCTAssertEqual(f.map(\.name), ["LuLu", "Little Snitch", "Malwarebytes"])
        XCTAssertEqual(f.map(\.choice), [.lulu, .littlesnitch, nil])
        XCTAssertEqual(f[1].state, "only its network extension was found, not the app")
        XCTAssertEqual(Detector.find(extensions: []) { _ in false }, [])
        XCTAssertEqual(Detector.candidates(["192.168.1.2", "8.8.8.8", "100.100.100.100", "127.0.0.1", "fd00::2"]), ["pi.hole", "192.168.1.2", "[fd00::2]"])
    }
    func testListLuLuCannotRead() {
        var s = LuLuStatus(); s.installed = true; s.filterRunning = true; s.prefsReadable = true
        for p in ["/Users/sam/Desktop/blocked.txt", "file:///Users/sam/Downloads/b.txt"] {
            s.blockList = p; XCTAssertTrue(s.listIsOutOfReach)
            guard case .waiting(let why) = s.engineStatus(for: URL(fileURLWithPath: p)) else { return XCTFail() }
            XCTAssertTrue(why.contains("does not let LuLu"))
        }
        for p in ["/Users/sam/Library/Application Support/Wherebound/blocked.txt", "https://a.example/Users/x/Desktop", ""] { s.blockList = p; XCTAssertFalse(s.listIsOutOfReach, p) }
    }
}
