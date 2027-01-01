// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

final class EarlierTests: XCTestCase {
    var base: URL!
    let suite = "local.wherebound.test.\(UUID())"
    override func setUp() { base = FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-\(UUID())") }
    override func tearDown() { try? FileManager.default.removeItem(at: base); UserDefaults().removePersistentDomain(forName: suite) }
    func put(_ path: String, _ text: String) throws {
        let u = base.appendingPathComponent(path)
        try FileManager.default.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true); try Data(text.utf8).write(to: u)
    }
    var folder: String { Earlier.dataFolder(in: base).lastPathComponent }

    func testFreshInstall() { XCTAssertEqual(folder, "Wherebound") }
    func testEarlierFolderStaysInUse() throws {
        let old = base.appendingPathComponent("Outbound")
        try put("Outbound/blocked.txt", "# Written by Outbound. Edit blocks in the app\nads.example.net\n"); XCTAssertEqual(folder, "Outbound")
        // A real engine in that folder keeps the blocks, and rewriting the list keeps the folder recognised.
        let e = try ListEngine(directory: old, blocker: LuLuBlocker(directory: old)); try e.block(.name("a.example.net"), addresses: [], apps: [], confirmed: false)
        try FileManager.default.removeItem(at: old.appendingPathComponent("blocks.json")); try put("Outbound/signers.json", "{}"); XCTAssertEqual(folder, "Outbound")
    }
    func testSomeoneElsesFolderIsLeftAlone() throws { try put("Outbound/blocked.txt", "other product"); try put("Outbound/config.json", "{}"); XCTAssertEqual(folder, "Wherebound") }
    func testNewFolderWinsOnceUsed() throws { try put("Outbound/blocks.json", "{}"); try put("Wherebound/blocks.json", "{}"); XCTAssertEqual(folder, "Wherebound") }

    func testSettingsCarryOverOnce() throws {
        let new = UserDefaults(suiteName: suite)!
        var a = AlertSettings(); a.on = true; a.muted = ["curl"]
        let old: [String: Any] = ["blocker": "pihole", "historyDays": 90, "alerts": try JSONEncoder().encode(a), "NSWindow Frame main": "1 2"]
        new.set(7, forKey: "historyDays")
        XCTAssertTrue(Earlier.carryOver(from: old, to: new))
        XCTAssertEqual(new.string(forKey: "blocker"), "pihole"); XCTAssertEqual(new.integer(forKey: "historyDays"), 7, "a newer choice stays"); XCTAssertNil(new.object(forKey: "NSWindow Frame main"))
        XCTAssertEqual(try JSONDecoder().decode(AlertSettings.self, from: XCTUnwrap(new.data(forKey: "alerts"))).muted, ["curl"])
        new.set("lulu", forKey: "blocker"); XCTAssertFalse(Earlier.carryOver(from: old, to: new)); XCTAssertEqual(new.string(forKey: "blocker"), "lulu")
    }
    func testNothingToCarry() { XCTAssertFalse(Earlier.carryOver(from: nil, to: UserDefaults(suiteName: suite)!)) }

    func testKeychain() throws {
        let new = "wherebound-test-\(UUID())", old = "wherebound-test-old-\(UUID())"
        defer { for s in [new, old] { try? Keychain.set(nil, for: "k", service: s, earlier: s) } }
        XCTAssertNil(Keychain.get("k", service: new, earlier: old))
        do { try Keychain.set("made-up", for: "k", service: old, earlier: old) } catch { throw XCTSkip("no keychain here") }
        XCTAssertEqual(Keychain.get("k", service: new, earlier: old), "made-up")
        XCTAssertEqual(Keychain.get("k", service: new, earlier: new), "made-up", "now saved under the new name")
        XCTAssertEqual(Keychain.get("k", service: old, earlier: old), "made-up", "the old one is still there")
        try Keychain.set(nil, for: "k", service: new, earlier: old); XCTAssertNil(Keychain.get("k", service: new, earlier: old), "disconnecting removes both")
    }
}
