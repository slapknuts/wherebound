// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

func ip(_ s: String) -> IPAddress { IPAddress(s)! }

final class NettopTests: XCTestCase {
    let header = ",interface,state,bytes_in,bytes_out,"

    func run(_ lines: [String]) -> NettopSample? {
        var p = NettopParser()
        for l in lines { XCTAssertNil(p.feed(l)) }
        return p.flush()
    }

    func testFlowsV4V6AndListeners() {
        let s = run([header,
            "launchd.1,,,0,0,", "tcp4 *:22<->*:*,,Listen,,,",
            "Google Chrome H.812,,,10,20,",
            "tcp4 192.168.1.5:50186<->93.184.216.34:443,en0,Established,5147976,5625805,\r",
            "tcp6 fe80::1%en0.54153<->2606:4700::1111.443,en0,Established,1,2,",
            "udp4 192.168.1.5:5000<->1.1.1.1:443,en0,,3,4,",
            "udp4 *:5353<->*:*,en0,,,,"])!
        XCTAssertEqual(s.listening, [22])
        XCTAssertEqual(s.pids, [1, 812])
        XCTAssertEqual(s.flows.count, 3)
        XCTAssertEqual(s.flows[0].process, "Google Chrome H")
        XCTAssertEqual(s.flows[0].bytesOut, 5625805)
        XCTAssertEqual(s.flows[0].key.remote, Endpoint(ip: ip("93.184.216.34"), port: 443))
        XCTAssertEqual(s.flows[1].key.remote.ip, ip("2606:4700::1111"))
        XCTAssertEqual(s.flows[2].key.proto, .udp)
    }

    func testCommaAndDotsInProcessName() {
        let s = run([header, "a, b.c.99,,,1,1,", "tcp4 10.0.0.1:1<->8.8.8.8:53,en0,Established,1,1,"])!
        XCTAssertEqual(s.flows.first?.process, "a, b.c")
        XCTAssertEqual(s.flows.first?.pid, 99)
    }

    func testUnknownRowDoesNotInheritApp() {
        let s = run([header, "good.1,,,1,1,", "???,,,1,1,", "tcp4 10.0.0.1:1<->8.8.8.8:53,en0,Established,1,1,"])!
        XCTAssertTrue(s.flows.isEmpty)
    }

    func testNewHeaderEndsSampleAndColumnOrderIsRead() {
        var p = NettopParser()
        XCTAssertNil(p.feed(",bytes_out,bytes_in,state,interface,"))
        XCTAssertNil(p.feed("x.5,,,,,"))
        XCTAssertNil(p.feed("tcp4 10.0.0.1:1<->8.8.8.8:53,7,9,Established,en0,"))
        let s = p.feed(header)
        XCTAssertEqual(s?.flows.first?.bytesIn, 9)
        XCTAssertEqual(s?.flows.first?.bytesOut, 7)
        XCTAssertNil(p.flush())
    }

    func testGarbageIsIgnored() {
        var p = NettopParser()
        for l in ["", ",,,,", "tcp4 <->", "tcp4 1:2<->3:4,,,,,", "\u{0}\u{1}", "x.999999999999,,,,,"] { XCTAssertNil(p.feed(l)) }
        _ = p.feed(header)
        for l in ["a.1,,,,,", "tcp4 <->,,,,,", "tcp4 1.1.1.1:99999<->1.1.1.1:443,,,,,", "tcp6 .<->.,,,,,"] { XCTAssertNil(p.feed(l)) }
        XCTAssertEqual(p.flush()?.flows.count, 0)
    }
}

final class DNSTests: XCTestCase {
    func name(_ s: String) -> [UInt8] { s.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0] }
    func header(answers: Int, flags: [UInt8] = [0x81, 0x80]) -> [UInt8] { [0x12, 0x34] + flags + [0, 1, 0, UInt8(answers), 0, 0, 0, 0] }
    func record(_ owner: [UInt8], type: UInt8, _ data: [UInt8]) -> [UInt8] {
        owner + [0, type, 0, 1, 0, 0, 0, 60, UInt8(data.count >> 8), UInt8(data.count & 255)] + data
    }
    func question(_ s: String, type: UInt8 = 1) -> [UInt8] { name(s) + [0, type, 0, 1] }

    func testAnswerWithPointer() {
        let m = DNSParser.parse(header(answers: 1) + question("WWW.Example.com") + record([0xc0, 12], type: 1, [93, 184, 216, 34]))
        XCTAssertEqual(m?.question, "www.example.com")
        XCTAssertEqual(m?.addresses, [ip("93.184.216.34")])
        XCTAssertEqual(m?.id, 0x1234)
    }

    func testCNAMEChainMapsToQuestionInAnyOrder() {
        let p = header(answers: 3) + question("shop.example")
            + record(name("edge.cdn.net"), type: 1, [1, 2, 3, 4])
            + record([0xc0, 12], type: 5, name("alias.cdn.net"))
            + record(name("alias.cdn.net"), type: 5, name("edge.cdn.net"))
        XCTAssertEqual(DNSParser.parse(p)?.addresses, [ip("1.2.3.4")])
    }

    func testUnrelatedOwnerIsIgnored() {
        let p = header(answers: 1) + question("a.example") + record(name("bank.example"), type: 1, [1, 2, 3, 4])
        XCTAssertEqual(DNSParser.parse(p)?.addresses, [])
    }

    func testCNAMELoopEnds() {
        let p = header(answers: 2) + question("a.example")
            + record(name("a.example"), type: 5, name("b.example")) + record(name("b.example"), type: 5, name("a.example"))
        XCTAssertEqual(DNSParser.parse(p)?.addresses, [])
    }

    func testCompressionLoops() {
        XCTAssertNil(DNSParser.parse(header(answers: 0) + [0xc0, 12, 0, 1, 0, 1]))           // points at itself
        XCTAssertNil(DNSParser.parse(header(answers: 0) + [1, 97, 0xc0, 12, 0, 1, 0, 1]))     // label, then back to its own start
        XCTAssertNil(DNSParser.parse(header(answers: 0) + [0xc0, 40, 0, 1, 0, 1]))           // forwards
        XCTAssertNil(DNSParser.parse(header(answers: 0) + [0xc0, 0, 0, 1, 0, 1]))            // into the header
    }

    func testEveryTruncationIsSafe() {
        let p = header(answers: 2) + question("www.example.com") + record([0xc0, 12], type: 5, name("x.example.com"))
            + record(name("x.example.com"), type: 28, [0x26, 0x06, 0x47, 0] + [UInt8](repeating: 0, count: 11) + [1])
        XCTAssertEqual(DNSParser.parse(p)?.addresses, [ip("2606:4700::1")])
        for n in 0..<p.count { XCTAssertEqual(DNSParser.parse(Array(p[0..<n]))?.addresses ?? [], []) }
    }

    func testRandomBytesNeverCrash() {
        var g = SystemRandomNumberGenerator()
        for _ in 0..<20_000 {
            var p = header(answers: 3) + question("a.example") + (0..<40).map { _ in UInt8.random(in: 0...255, using: &g) }
            p[Int.random(in: 0..<p.count, using: &g)] = .random(in: 0...255, using: &g)
            _ = DNSParser.parse(p)
            _ = ClientHello.parse([0x16, 3, 1] + p)
            for l in [LinkType.ethernet, .null, .raw] { _ = PacketDecoder.decode([0x45] + p, link: l) }
        }
    }

    func testHostileNamesAreRefused() {
        XCTAssertNil(DNSParser.parse(header(answers: 0) + [5] + Array("a\n8.8".utf8) + [0, 0, 1, 0, 1]))
        XCTAssertNil(DNSParser.parse(header(answers: 0) + [3] + Array("a.b".utf8) + [0, 0, 1, 0, 1]))
    }

    func packet(_ payload: [UInt8], from: (String, UInt16), to: (String, UInt16)) -> [UInt8] {
        func be(_ v: Int) -> [UInt8] { [UInt8(v >> 8 & 255), UInt8(v & 255)] }
        let udp = be(Int(from.1)) + be(Int(to.1)) + be(8 + payload.count) + [0, 0] + payload
        return [2, 0, 0, 0, 0x45, 0] + be(20 + udp.count) + [0, 0, 0, 0, 64, 17, 0, 0] + ip(from.0).bytes + ip(to.0).bytes + udp
    }

    func testAnswerNeedsMatchingQuery() {
        let q = header(answers: 0, flags: [1, 0]) + question("www.example.com")
        let a = header(answers: 1) + question("www.example.com") + record([0xc0, 12], type: 1, [93, 184, 216, 34])
        let ask = packet(q, from: ("100.1.1.1", 5555), to: ("100.100.100.100", 53))
        let reply = packet(a, from: ("100.100.100.100", 53), to: ("100.1.1.1", 5555))
        let forged = packet(a, from: ("6.6.6.6", 53), to: ("100.1.1.1", 5555))
        var r = PacketReader()
        XCTAssertNil(r.read(reply, link: .null, now: 0))
        XCTAssertNil(r.read(ask, link: .null, now: 1))
        XCTAssertNil(r.read(forged, link: .null, now: 1))
        XCTAssertEqual(r.read(reply, link: .null, now: 1), .dns(name: "www.example.com", addresses: [ip("93.184.216.34")]))
        XCTAssertNil(r.read(reply, link: .null, now: 1), "a query is answered once")
    }
}

final class TLSTests: XCTestCase {
    func be(_ v: Int) -> [UInt8] { [UInt8(v >> 8 & 255), UInt8(v & 255)] }
    func hello(_ host: String?, padding: Int = 0) -> [UInt8] {
        var ext = be(0xfe0d) + be(4) + [1, 2, 3, 4] // browsers send this even without real ECH
        if padding > 0 { ext += be(21) + be(padding) + [UInt8](repeating: 0, count: padding) }
        if let host { let h = Array(host.utf8); ext += be(0) + be(h.count + 5) + be(h.count + 3) + [0] + be(h.count) + h }
        let body = [3, 3] + [UInt8](repeating: 7, count: 32) + [0] + be(2) + [0x13, 1] + [1, 0] + be(ext.count) + ext
        return [1, 0] + be(body.count) + body
    }
    func record(_ hs: [UInt8]) -> [UInt8] { [0x16, 3, 1] + be(hs.count) + hs }
    let key = FlowKey(proto: .tcp, local: Endpoint(ip: ip("10.0.0.1"), port: 1000), remote: Endpoint(ip: ip("1.1.1.1"), port: 443))

    /// "-" when the hello is complete but has no usable name; nil when it is not a complete hello.
    func name(_ b: [UInt8]) -> String? { if case .hello(let i) = ClientHello.parse(b) { return i.name ?? "-" }; return nil }

    func testName() {
        XCTAssertEqual(name(record(hello("Example.COM"))), "example.com")
        XCTAssertEqual(name(record(hello(nil))), "-")
    }
    func testECHOuterAndAddressAreNotNames() {
        XCTAssertEqual(name(record(hello("cloudflare-ech.com"))), "-")
        XCTAssertEqual(name(record(hello("1.2.3.4"))), "-")
        XCTAssertEqual(name(record(hello("a\nb.com"))), "-")
    }
    func testSplitOverRecords() {
        let h = hello("example.com")
        XCTAssertEqual(name(record(Array(h[..<50])) + record(Array(h[50...]))), "example.com")
    }
    func testEveryTruncationNeedsMore() {
        let r = record(hello("example.com"))
        for n in 0..<r.count { XCTAssertEqual(ClientHello.parse(Array(r[..<n])), .needMore) }
    }
    func testNotTLS() {
        XCTAssertEqual(ClientHello.parse(Array("GET / HTTP/1.1".utf8)), .notHello)
        XCTAssertEqual(ClientHello.parse([0x16, 3, 1, 0xff, 0xff, 1]), .notHello)
    }
    func testSegmentsInOrderOutOfOrderOverlappingAndWrapping() {
        let r = record(hello("example.com", padding: 1800))
        let base = UInt32.max - 700 // sequence number wraps inside the hello
        func seg(_ a: Int, _ b: Int) -> (UInt32, ArraySlice<UInt8>) { (base &+ UInt32(a), r[a..<b]) }
        for order in [[seg(0, 1400), seg(1400, r.count)], [seg(0, 600), seg(1400, r.count), seg(500, 1400)]] {
            var a = HelloAssembler()
            for s in order.dropLast() { XCTAssertNil(a.feed(key, seq: s.0, payload: s.1, now: 0)) }
            XCTAssertEqual(a.feed(key, seq: order.last!.0, payload: order.last!.1, now: 0)?.name, "example.com")
            XCTAssertTrue(a.isEmpty)
        }
    }
    func testAssemblerStaysBounded() {
        var a = HelloAssembler()
        for i in 0..<5000 {
            let k = FlowKey(proto: .tcp, local: Endpoint(ip: ip("10.0.0.1"), port: UInt16(i + 1)), remote: key.remote)
            XCTAssertNil(a.feed(k, seq: 0, payload: [0x16, 3, 1, 1, 0, 1], now: 0))
        }
        XCTAssertNil(a.feed(key, seq: 0, payload: [1, 2, 3], now: 0))
    }
}

final class NameTests: XCTestCase {
    let a = ip("1.2.3.4")
    func testRanking() {
        var s = NameStore()
        XCTAssertEqual(s.best(for: a, started: 10, tls: nil, owner: nil), ResolvedName(name: "1.2.3.4", source: .none))
        XCTAssertEqual(s.best(for: a, started: 10, tls: nil, owner: "Acme").source, .owner)
        s.addReverse(name: "host1.acme.net", ip: a)
        XCTAssertEqual(s.best(for: a, started: 10, tls: nil, owner: "Acme").source, .reverseDNS)
        s.add(name: "shop.example", ip: a, now: 9)
        XCTAssertEqual(s.best(for: a, started: 10, tls: nil, owner: "Acme"), ResolvedName(name: "shop.example", source: .dns))
        XCTAssertEqual(s.best(for: a, started: 10, tls: "api.example", owner: nil), ResolvedName(name: "api.example", source: .tls))
    }
    func testSharedAddressPrefersLookupBeforeConnection() {
        var s = NameStore()
        s.add(name: "first.example", ip: a, now: 1)
        s.add(name: "second.example", ip: a, now: 9)
        s.add(name: "later.example", ip: a, now: 50)
        XCTAssertEqual(s.best(for: a, started: 10, tls: nil, owner: nil).name, "second.example")
        XCTAssertEqual(s.names(for: a), ["later.example", "second.example", "first.example"])
        XCTAssertEqual(s.addresses(for: "first.example"), [a])
    }
    func testBounded() {
        var s = NameStore(maxIPs: 100)
        for i in 0..<1000 { s.add(name: "n\(i).example", ip: IPAddress(v4: UInt32(i)), now: Double(i)) }
        XCTAssertTrue(s.addresses(for: "n0.example").isEmpty)
        XCTAssertEqual(s.addresses(for: "n999.example").count, 1)
    }
    func testBundleNames() {
        XCTAssertEqual(Processes.enclosingBundle("/Applications/Google Chrome.app/Contents/Frameworks/X.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"), "/Applications/Google Chrome.app")
        XCTAssertNil(Processes.enclosingBundle("/usr/bin/curl"))
        XCTAssertEqual(Processes.identity(path: nil, fallback: "gone").name, "gone")
    }
    func testOwnerTable() throws {
        let f = FileManager.default.temporaryDirectory.appendingPathComponent("asn-\(UUID()).tsv")
        defer { try? FileManager.default.removeItem(at: f) }
        try "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n2606:4700::\t2606:4700:ffff::\t13335\tUS\tCLOUDFLARENET\nbroken\n"
            .write(to: f, atomically: true, encoding: .utf8)
        let t = try XCTUnwrap(ASNTable(file: f))
        XCTAssertEqual(t.count, 2)
        XCTAssertEqual(t.owner(of: ip("1.0.0.7")).map(ASNTable.friendly), "Cloudflare, Inc.")
        XCTAssertNil(t.owner(of: ip("1.0.2.1")))
        XCTAssertNil(t.owner(of: ip("0.9.9.9")))
        XCTAssertEqual(t.owner(of: ip("2606:4700::1")), "CLOUDFLARENET")
    }
}
