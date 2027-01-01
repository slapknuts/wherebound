// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import WhereboundCore

/// Made-up data for the README picture. Addresses are from the documentation ranges.
enum Sample {
    private static let now = Date().timeIntervalSince1970

    private static func make(_ app: String, _ bundle: String?, _ name: String, _ source: NameSource, _ owner: String?, _ ip: String,
                             _ bytes: (UInt64, UInt64), ago: Double, proto: Proto = .tcp, others: [String] = [], process: ProcessDetails? = nil, port: UInt16, signing: Signing = .apple, hello: Bool = true) -> Connection {
        var c = Connection(pid: 100, key: FlowKey(proto: proto, local: Endpoint(ip: IPAddress("10.0.0.2")!, port: port), remote: Endpoint(ip: IPAddress(ip)!, port: 443)),
                   app: AppIdentity(name: app, bundlePath: bundle, executablePath: bundle.map { $0 + "/Contents/MacOS/\(app)" } ?? "/usr/bin/\(app)"), process: process,
                   name: ResolvedName(name: name, source: source), otherNames: others, owner: owner, interface: "en0",
                   bytesIn: bytes.0, bytesOut: bytes.1, firstSeen: now - ago, lastSeen: now, isLocal: false)
        c.signing = signing
        if hello, proto == .tcp { c.wire = .tls; c.tls = HelloInfo(name: source == .tls ? name : nil, alpn: ["h2", "http/1.1"], version: "1.3", ja4: nil) }
        var f = Collector.facts(c, watched: true, quietFor: 60, checkIn: signing == .unsigned ? 60 : nil)
        f.ip = IPAddress("8.8.8.8")! // the documentation ranges count as private
        c.assessment = PurposeEngine.standard.assess(f)
        return c
    }

    private static let script = ProcessDetails(
        key: ProcessKey(pid: 4242, startSeconds: Int(now) - 75, startMicros: 0), path: "/opt/homebrew/bin/python3", user: "sam", restricted: false,
        arguments: ["python3", "backup.py", "--bucket", "photos", "--token", "sample-not-a-real-token"], workingDirectory: "/Users/sam/Projects/backup",
        chain: [.init(pid: 1, name: "launchd"), .init(pid: 300, name: "Terminal"), .init(pid: 310, name: "zsh"), .init(pid: 4242, name: "python3 backup.py")])

    static let live = [
        make("python3", nil, "storage.example.com", .tls, "Sample Cloud Inc", "198.51.100.60", (12_400, 48_220_113), ago: 74, others: ["cdn.example.org"],
             process: script, port: 50008, signing: .adhoc),
        make("Safari", "/Applications/Safari.app", "www.example.com", .tls, "Example Hosting", "203.0.113.10", (1_840_220, 48_110), ago: 95, port: 50001),
        make("Safari", "/Applications/Safari.app", "images.example.com", .tls, "Example Hosting", "203.0.113.11", (9_204_118, 61_004), ago: 94, port: 50002),
        make("Safari", "/Applications/Safari.app", "ads.example.net", .dns, "Sample Ads Ltd", "198.51.100.77", (210_554, 92_310), ago: 90,
             others: ["cdn.example.org", "fonts.example.org"], port: 50003),
        make("Mail", "/System/Applications/Mail.app", "imap.example.org", .dns, "Sample Mail Co", "192.0.2.25", (88_120, 12_400), ago: 1800, port: 50004),
        make("Notes", "/System/Applications/Notes.app", "sync.example.com", .tls, "Example Hosting", "203.0.113.40", (41_020, 38_777), ago: 640, port: 50005),
        make("helper", nil, "host-40.example.net", .reverseDNS, "Sample Cloud Inc", "198.51.100.40", (31_120, 22_048), ago: 1200, port: 50006, signing: .unsigned),
        make("updater", nil, "Sample Cloud Inc", .owner, "Sample Cloud Inc", "198.51.100.41", (900, 1_200), ago: 8, proto: .udp, port: 50007, signing: .developer("Sample Software Ltd")),
    ]
    static var snapshot: Snapshot {
        var s = Snapshot()
        s.live = live; s.captureInterfaces = ["en0"]; s.ownerRows = 1
        return s
    }
    private static func visit(_ app: String, _ to: String, _ owner: String, _ p: Purpose, _ n: Int, _ received: Int64, _ sent: Int64, days: Double, script: String = "") -> Visit {
        Visit(hour: 0, app: app, script: script, destination: to, site: Site.of(to), owner: owner, port: 443, proto: "TCP", purpose: p,
              first: now - days * 86_400, last: now - days * 900, connections: n, received: received, sent: sent, look: app == "helper")
    }
    static let visits: [Visit] = [
        visit("python3", "storage.example.com", "Sample Cloud Inc", .sync, 4, 51_200, 912_400_113, days: 1, script: "backup.py"),
        visit("Safari", "www.example.com", "Example Hosting", .web, 31, 48_840_220, 1_048_110, days: 2),
        visit("Mail", "imap.example.org", "Sample Mail Co", .email, 112, 9_288_120, 612_400, days: 3),
        visit("helper", "host-40.example.net", "Sample Cloud Inc", .unknown, 1440, 901_120, 622_048, days: 5),
        visit("Notes", "sync.example.com", "Example Hosting", .sync, 18, 1_041_020, 838_777, days: 5.5),
        visit("updater", "downloads.example.net", "Sample Cloud Inc", .update, 2, 210_500_900, 11_200, days: 6),
    ]
    static let profiles = [Profile(id: "home", name: "Home", networks: ["a"]), Profile(id: "out", name: "Public Wi-Fi", alerts: .worthALook)]
    static let report: PrivacyReport = {
        let ads = visit("Safari", "ads.example.net", "Sample Ads Ltd", .ads, 212, 1_400_000, 310_000, days: 4), stats = visit("updater", "stats.example.org", "Sample Cloud Inc", .telemetry, 48, 20_000, 96_000, days: 3)
        return PrivacyReport(from: Date(timeIntervalSince1970: now - 7 * 86_400), to: Date(timeIntervalSince1970: now), visits: visits + [ads, stats], new: [ads, visits[0], visits[5]])
    }()
    static let odd = live.first { $0.app.name == "helper" }!.id
    static let request = BlockRequest(target: .name("ads.example.net"), addresses: [IPAddress("198.51.100.77")!],
                                      otherNames: ["cdn.example.org", "login.tailscale.com"], apps: ["Safari"],
                                      critical: Hostname.criticalReason("login.tailscale.com"))
    static let selected = live[0].id
    static let entries = [BlockEntry(target: .name("tracker.example.net"), addresses: ["198.51.100.90"], created: Date(), confirmedCritical: false)]
    static let sharing: SharingPolicy = {
        var p = SharingPolicy()
        p.block = true
        p.sites = ["example.com": .init(), "example.org": .init(allow: [.analytics])]
        var notes = SharingApp(AppIdentity(name: "Notes Plus", bundlePath: "/Applications/Notes Plus.app", executablePath: nil))!
        notes.places = ["ads.example.net": false]
        p.apps = [notes]
        return p
    }()
    static let sharingLog = SharingLog(rows: [
        .init(site: "example.com", company: "ads.example.net", kind: .ads, action: .blocked, why: .choice, count: 14, last: now),
        .init(site: "example.com", company: "stats.example.net", kind: .analytics, action: .blocked, why: .choice, count: 6, last: now - 5),
        .init(site: "example.org", company: "stats.example.net", kind: .analytics, action: .cleaned, why: .set, count: 3, last: now - 60),
    ], choices: ["example.com": []])
    static let appLog = SharingLog(rows: [
        .init(site: "Notes Plus", company: "stats.example.net", kind: .analytics, action: .blocked, why: .rule, count: 9, last: now),
        .init(site: "Notes Plus", company: "ads.example.net", kind: nil, action: .blocked, why: .place, count: 2, last: now - 9),
        .init(site: "Notes Plus", company: "example.com", kind: nil, action: .allowed, why: .other, count: 31, last: now - 2),
    ])
}
