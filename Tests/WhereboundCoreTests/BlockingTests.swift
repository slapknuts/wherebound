// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

final class BlockingTests: XCTestCase {
    var dir: URL!
    override func setUp() { dir = FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-\(UUID())") }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }
    func engine() throws -> ListEngine { try ListEngine(directory: dir, blocker: LuLuBlocker(directory: dir) { .waiting("test") }) }
    func lines() throws -> [String] {
        try String(contentsOf: dir.appendingPathComponent("blocked.txt"), encoding: .utf8).split(separator: "\n").map(String.init).filter { !$0.hasPrefix("#") }
    }

    func testBlockWritesNameAndPublicAddressesOnly() throws {
        let e = try engine()
        try e.block(.name("Ads.Example.com."), addresses: [ip("93.184.216.34"), ip("10.0.0.1"), ip("2606:4700::1")], apps: [], confirmed: false)
        XCTAssertEqual(try lines(), ["ads.example.com", "93.184.216.34", "2606:4700::1"])
        try e.unblock(.name("ads.example.com"))
        XCTAssertEqual(try lines(), [])
    }

    func testRefusals() throws {
        let e = try engine()
        for bad in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1", "100.100.100.100", "224.0.0.251",
                    "255.255.255.255", "0.0.0.0", "::", "::1", "fe80::1", "fd7a:115c:a1e0::53", "ff02::fb", "::ffff:192.168.1.1", "64:ff9b::a00:1", "2002:c0a8:101::1"] {
            XCTAssertThrowsError(try e.block(.ip(bad), addresses: [], apps: [], confirmed: true), bad)
            XCTAssertNil(ListEngine.line(bad), bad)
        }
        for bad in ["0.0.0.0/0", "::/0", "1.2.3.4/0", "1.2.3.4/24", "localhost", "router", "printer.local", "nas.lan", "*", "*.com", "", ".",
                    "a b.com", "evil.com\n0.0.0.0", "127.1", "0x7f.0x1", "1.0.0.10.in-addr.arpa"] {
            XCTAssertThrowsError(try e.block(.name(bad), addresses: [], apps: [], confirmed: true), bad)
            XCTAssertNil(ListEngine.line(bad), bad)
        }
        XCTAssertEqual(try lines(), [])
    }

    func testCriticalNeedsConfirmation() throws {
        let e = try engine()
        func needs(_ t: BlockTarget, _ ips: Set<IPAddress> = [], _ apps: Set<String> = []) {
            XCTAssertThrowsError(try e.block(t, addresses: ips, apps: apps, confirmed: false)) {
                guard case BlockRefusal.needsConfirmation = $0 else { return XCTFail("\($0)") }
            }
        }
        needs(.name("controlplane.tailscale.com"))
        needs(.name("gateway.icloud.com"))
        needs(.ip("17.57.144.43"))
        needs(.name("x.example"), [ip("17.1.1.1")])
        needs(.ip("8.8.4.4"), [], ["Tailscale Network Extension"])
        XCTAssertEqual(try lines(), [])
        XCTAssertNil(Hostname.criticalReason("notapple.com"))
        try e.block(.ip("17.57.144.43"), addresses: [], apps: [], confirmed: true)
        XCTAssertEqual(try lines(), ["17.57.144.43"])
    }

    func testNewAddressesAreAddedButNotHijacked() throws {
        let e = try engine()
        try e.block(.name("ads.example"), addresses: [ip("8.8.1.1")], apps: [], confirmed: false)
        let shared = ip("9.9.1.1")
        e.observe(name: "ads.example", addresses: [ip("8.8.1.2"), ip("192.168.1.1"), ip("17.1.1.1"), shared]) {
            $0 == shared ? ["login.tailscale.com"] : []
        }
        e.observe(name: "other.example", addresses: [ip("8.8.1.9")]) { _ in [] }
        XCTAssertEqual(try lines(), ["ads.example", "8.8.1.1", "8.8.1.2"])
    }

    func testStateSurvivesAndBrokenStateIsKept() throws {
        try engine().block(.name("ads.example"), addresses: [], apps: [], confirmed: false)
        XCTAssertEqual(try engine().entries.map(\.target), [.name("ads.example")])
        let state = dir.appendingPathComponent("blocks.json")
        try "broken".write(to: state, atomically: true, encoding: .utf8)
        let e = try engine()
        XCTAssertNotNil(e.problem)
        XCTAssertThrowsError(try e.block(.name("b.example"), addresses: [], apps: [], confirmed: false))
        XCTAssertEqual(try String(contentsOf: state, encoding: .utf8), "broken")
        XCTAssertEqual(try lines(), ["ads.example"])
    }

    func testImport() throws {
        let e = try engine()
        let r = try e.importLines("# mine\nads.example # note\n\n8.8.1.1\r\n127.0.0.1\nads.example\napple.com\n0.0.0.0/0\n")
        XCTAssertEqual(r.kept, 2)
        XCTAssertEqual(r.skipped, 3)
        XCTAssertEqual(try lines(), ["ads.example", "8.8.1.1"])
    }

    func testLuLuStatusNeedsEveryStep() {
        let f = URL(fileURLWithPath: "/tmp/blocked.txt")
        var s = LuLuStatus()
        func active() -> Bool { s.engineStatus(for: f) == .active }
        s.installed = true; s.filterRunning = true; s.prefsReadable = true
        XCTAssertFalse(active())
        s.blockList = "/tmp/other.txt"; XCTAssertFalse(active())
        s.blockList = f.path; XCTAssertTrue(active())
        s.turnedOff = true; XCTAssertFalse(active())
        s.turnedOff = false; s.filterRunning = false; XCTAssertFalse(active())
    }
}
