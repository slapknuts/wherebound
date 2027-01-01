// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

/// Packet events and nettop samples in, named connections and a block list out.
final class CollectorTests: XCTestCase {
    func flow(_ port: UInt16, _ remote: String, pid: Int32 = 999_999, process: String = "demo") -> NettopFlow {
        NettopFlow(pid: pid, process: process, key: key(port, remote), interface: "en0", state: "Established", bytesIn: 5, bytesOut: 6)
    }
    func key(_ port: UInt16, _ remote: String) -> FlowKey {
        FlowKey(proto: .tcp, local: Endpoint(ip: ip("10.0.0.2"), port: port), remote: Endpoint(ip: ip(remote), port: 443))
    }

    func testFromPacketsToBlockList() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-\(UUID())")
        defer { try? FileManager.default.removeItem(at: dir) }
        let engine = try ListEngine(directory: dir, blocker: LuLuBlocker(directory: dir) { .waiting("test") })
        let c = Collector()
        c.reverseLookups = false
        var last = Snapshot()
        c.onUpdate = { last = $0 }
        c.onDNS = { engine.observe(name: $0, addresses: $1, names: $2) }

        c.queue.sync {
            c.handle(.dns(name: "ads.example", addresses: [ip("8.8.1.1"), ip("8.8.1.2")]), 100)
            c.handle(.dns(name: "fonts.example", addresses: [ip("8.8.1.2")]), 101)
            c.handle(.hello(key(1001, "8.8.1.2"), HelloInfo(name: "fonts.example")), 102)
            var s = NettopSample()
            s.pids = [999_999]; s.listening = [22]
            s.flows = [flow(1000, "8.8.1.1"), flow(1001, "8.8.1.2"), flow(22, "9.9.9.9"), flow(1002, "9.9.1.1")]
            c.handle(s, now: 103)
        }
        let byPort = Dictionary(uniqueKeysWithValues: last.live.map { ($0.key.local.port, $0) })
        XCTAssertNil(byPort[22], "incoming connections are left out")
        XCTAssertEqual(byPort[1000]?.name, ResolvedName(name: "ads.example", source: .dns))
        XCTAssertEqual(byPort[1001]?.name, ResolvedName(name: "fonts.example", source: .tls))
        XCTAssertEqual(byPort[1001]?.otherNames, ["ads.example"])
        XCTAssertEqual(byPort[1002]?.name.source, NameSource.none)
        XCTAssertEqual(byPort[1000]?.app.name, "demo")

        // A later lookup on the same address must not rename an open connection.
        c.queue.sync {
            c.handle(.dns(name: "new.example", addresses: [ip("8.8.1.1")]), 104)
            var s = NettopSample(); s.pids = [999_999]; s.flows = [flow(1000, "8.8.1.1")]
            c.handle(s, now: 105)
        }
        XCTAssertEqual(last.live.first?.name.name, "ads.example")
        XCTAssertEqual(last.history.count, 2)

        let r = c.related(name: "ads.example", ip: ip("8.8.1.1"))
        XCTAssertEqual(r.addresses, [ip("8.8.1.1"), ip("8.8.1.2")])
        XCTAssertEqual(r.otherNames, ["fonts.example", "new.example"])
        try c.queue.sync {
            try engine.block(.name("ads.example"), addresses: r.addresses, apps: ["demo"], confirmed: false)
            c.handle(.dns(name: "ads.example", addresses: [ip("8.8.1.3")]), 110)
        }
        let text = try String(contentsOf: dir.appendingPathComponent("blocked.txt"), encoding: .utf8).split(separator: "\n").dropFirst()
        XCTAssertEqual(Array(text), ["ads.example", "8.8.1.1", "8.8.1.2", "8.8.1.3"])
    }

    func testShortConnectionIsKept() {
        let c = Collector()
        c.reverseLookups = false
        var last = Snapshot()
        c.onUpdate = { last = $0 }
        c.queue.sync {
            c.handle(.hello(key(1, "8.8.1.1"), HelloInfo(name: "quick.example")), 100)
            c.handle(NettopSample(), now: 102)
            XCTAssertTrue(last.history.isEmpty)
            c.handle(NettopSample(), now: 106)
            c.handle(NettopSample(), now: 108)
        }
        XCTAssertEqual(last.history.map(\.name.name), ["quick.example"])
        XCTAssertNil(last.history.first?.bytesIn)
    }
}
