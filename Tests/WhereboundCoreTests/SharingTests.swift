// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

final class SharingTests: XCTestCase {
    private var folder: URL!
    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-sharing-\(UUID())")
        try SharingProxy.prepare(folder)
    }
    override func tearDown() { try? FileManager.default.removeItem(at: folder) }

    func testSiteNames() {
        XCTAssertEqual(SharingPolicy.site(" https://www.Example.com/a?b#c "), "example.com")
        XCTAssertEqual(SharingPolicy.site("shop.example.co.uk:443"), "example.co.uk")
        for bad in ["", "localhost", "192.0.2.1", "co.uk", "github.io", "exa mple.com", "com"] { XCTAssertNil(SharingPolicy.site(bad), bad) }
    }

    func testPolicyFile() throws {
        XCTAssertEqual(Set(SharingPolicy.listed.keys), ["ads", "analytics"])
        for d in SharingPolicy.listed.values.joined() { XCTAssertEqual(Hostname.blockable(d), d) }
        let file = folder.appendingPathComponent("policy.json")
        XCTAssertFalse(SharingPolicy.load(file).block, "watches only until the user says otherwise")
        var p = SharingPolicy()
        p.sites = ["example.com": .init(), "example.org": .init(allow: [.analytics]), "example.net": .init(allow: [])]; p.block = true
        try p.save(file)
        XCTAssertEqual(SharingPolicy.load(file), p)
        let sites = try XCTUnwrap((JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])?["sites"] as? [String: [String: Any]])
        XCTAssertTrue(sites["example.com"]!.isEmpty, "the filter reads a missing allow as: follow the site")
        XCTAssertEqual(sites["example.net"]?["allow"] as? [String], [])
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int, 0o600)
    }

    func testLogCountsAlikeRequestsOnce() throws {
        var log = SharingLog()
        let line = #"{"event":"request","time":5,"site":"example.com","company":"doubleclick.net","kind":"ads","why":"choice","action":"blocked"}"#
        let e = try XCTUnwrap(SharingEvent.parse(line.utf8))
        log.add(e); log.add(e)
        XCTAssertEqual(log.rows.map(\.count), [2])
        log.add(try XCTUnwrap(SharingEvent.parse(#"{"event":"choice","site":"example.com","allowed":["analytics"]}"#.utf8)))
        XCTAssertEqual(log.choices, ["example.com": [.analytics]])
        XCTAssertNil(SharingEvent.parse("[12:00] some log line".utf8))
    }

    func testBrowsers() {
        let b = SharingBrowser.find { $0 == "/Applications/Google Chrome.app" }
        XCTAssertEqual(b.map(\.name), ["Google Chrome"])
        XCTAssertTrue(b[0].arguments(port: 5, key: "k=", folder: folder).contains("--ignore-certificate-errors-spki-list=k="))
    }

    func testNoCertificateIsNotTrusted() throws {
        XCTAssertFalse(SharingCertificate.isTrusted(in: folder))
        let f = SharingCertificate.file(in: folder)
        try FileManager.default.createDirectory(at: f.deletingLastPathComponent(), withIntermediateDirectories: true)
        try "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".write(to: f, atomically: true, encoding: .utf8)
        XCTAssertFalse(SharingCertificate.isTrusted(in: folder))
    }

    func testApps() throws {
        XCTAssertNil(SharingApp(AppIdentity(name: "x", bundlePath: nil, executablePath: nil)))
        XCTAssertNil(SharingApp(AppIdentity(name: "x", bundlePath: "/Applications/a,b.app", executablePath: nil)), "a comma would name a second app")
        var a = try XCTUnwrap(SharingApp(AppIdentity(name: "Notes Plus", bundlePath: "/Applications/Notes Plus.app", executablePath: "/x")))
        let script = folder.appendingPathComponent("f.py")
        XCTAssertThrowsError(try SharingProxy.arguments(.apps, folder: folder, script: script, port: 0, apps: []), "no apps must never mean all apps")
        XCTAssertTrue(try SharingProxy.arguments(.apps, folder: folder, script: script, port: 0, apps: [a]).contains("local:/Applications/Notes Plus.app/"))
        a.places = ["example.com": false]
        var p = SharingPolicy(); p.apps = [a]
        let file = folder.appendingPathComponent("policy.json")
        try p.save(file)
        XCTAssertEqual(SharingPolicy.load(file).apps, [a])
        var log = SharingLog()
        for h in ["a.example.com", "b.example.com"] {
            log.add(try XCTUnwrap(SharingEvent.parse(#"{"event":"app","time":1,"app":"Notes Plus","host":"\#(h)","kind":null,"why":"other","action":"allowed"}"#.utf8)))
        }
        XCTAssertEqual(log.rows.map(\.company), ["example.com"]); XCTAssertEqual(log.rows.map(\.count), [2])
    }

    /// A stand-in for mitmdump that answers once and ends when its input closes.
    private func fake(_ body: String) throws -> URL {
        let f = folder.appendingPathComponent("mitmdump")
        try "#!/bin/sh\n\(body)\n".write(to: f, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: f.path)
        return f
    }

    func testStartsAndEndsWithItsInput() throws {
        let p = SharingProxy(folder: folder), ready = expectation(description: "ready"), ended = expectation(description: "ended")
        p.onEvent = { if $0.event == .ready, $0.port == 4321 { ready.fulfill() } }
        p.onEnd = { XCTAssertNil($0); ended.fulfill() }
        try p.start(fake(#"echo '{"event":"ready","port":4321,"key":"k"}'; cat >/dev/null"#), port: 0)
        wait(for: [ready], timeout: 10)
        p.stop()
        wait(for: [ended], timeout: 2.5)
        XCTAssertTrue(FileManager.default.fileExists(atPath: folder.appendingPathComponent("sharing_filter.py").path))
    }

    func testSaysWhyItStopped() throws {
        let p = SharingProxy(folder: folder), ended = expectation(description: "ended")
        p.onEnd = { XCTAssertEqual($0, "mitmproxy stopped: port in use"); ended.fulfill() }
        try p.start(fake("echo 'port in use' >&2; exit 1"), port: 0)
        wait(for: [ended], timeout: 10)
    }
}
