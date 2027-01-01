// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

public enum ClientHello: Equatable, Sendable {
    case needMore
    case notHello
    case hello(HelloInfo)

    public static let maxBytes = 32 * 1024

    /// Reads the server name from the first bytes a client sends. Input is hostile.
    public static func parse(_ d: [UInt8]) -> ClientHello {
        // Gather handshake bytes across TLS records.
        var hs: [UInt8] = [], i = 0
        var complete = false
        while i < d.count, !complete {
            guard d[i] == 0x16 else { return .notHello }
            if i + 1 < d.count, d[i + 1] != 3 { return .notHello }
            guard i + 5 <= d.count else { break }
            let len = Int(d[i + 3]) << 8 | Int(d[i + 4])
            guard len > 0, len <= 16384 + 256 else { return .notHello }
            hs += d[(i + 5)..<min(i + 5 + len, d.count)]
            i += 5 + len
            if let first = hs.first, first != 1 { return .notHello }
            if hs.count >= 4 {
                let need = Int(hs[1]) << 16 | Int(hs[2]) << 8 | Int(hs[3])
                guard need <= maxBytes else { return .notHello }
                complete = hs.count >= 4 + need
                if complete { hs = Array(hs[4..<4 + need]) }
            }
        }
        guard complete else { return d.count >= maxBytes ? .notHello : .needMore }
        return body(hs)
    }

    private static func body(_ b: [UInt8]) -> ClientHello {
        var r = Reader(b[...])
        guard let legacy = r.u16(), r.skip(32), let sid = r.u8(), r.skip(sid), let suites = r.u16(), let list = r.take(suites),
              let comp = r.u8(), r.skip(comp) else { return .notHello }
        let ciphers = numbers(list)
        var name: String?, alpn: [[UInt8]] = [], types: [Int] = [], signatures: [Int] = [], offered: [Int] = []
        func finish() -> ClientHello {
            let version = offered.filter { !JA4.isGrease($0) }.max() ?? legacy
            let readable = alpn.prefix(8).map { Untrusted.clean(String(decoding: $0, as: UTF8.self), limit: 24) }
            return .hello(HelloInfo(name: name, alpn: readable, version: [0x0304: "1.3", 0x0303: "1.2", 0x0302: "1.1", 0x0301: "1.0"][version],
                                    ja4: JA4.fingerprint(version: version, hasName: types.contains(0), ciphers: ciphers, extensions: types, signatures: signatures, alpn: alpn.first)))
        }
        guard let extLen = r.u16() else { return finish() }
        guard let exts = r.take(extLen) else { return .notHello }
        r = Reader(exts)
        while let type = r.u16() {
            guard let len = r.u16(), let data = r.take(len) else { return .notHello }
            types.append(type)
            var n = Reader(data)
            switch type {
            case 0: // server name
                guard let listLen = n.u16(), let list = n.take(listLen) else { return .notHello }
                n = Reader(list)
                while name == nil, let kind = n.u8() {
                    guard let l = n.u16(), let host = n.take(l) else { return .notHello }
                    if kind == 0 {
                        guard let clean = Hostname.clean(String(decoding: host, as: UTF8.self)), IPAddress(clean) == nil, !Hostname.isECHOuter(clean) else { break }
                        name = clean
                    }
                }
            case 13: // signature algorithms
                if let l = n.u16(), let list = n.take(l) { signatures = numbers(list) }
            case 16: // ALPN
                if let l = n.u16(), let list = n.take(l) {
                    n = Reader(list)
                    while alpn.count < 32, let l = n.u8(), let v = n.take(l) { alpn.append(Array(v)) }
                }
            case 43: // supported versions
                if let l = n.u8(), let list = n.take(l) { offered = numbers(list) }
            default: break
            }
        }
        return finish()
    }

    private static func numbers(_ s: ArraySlice<UInt8>) -> [Int] {
        var r = Reader(s), out: [Int] = []
        while let v = r.u16() { out.append(v) }
        return out
    }

    private struct Reader {
        var s: ArraySlice<UInt8>
        init(_ s: ArraySlice<UInt8>) { self.s = s }
        mutating func take(_ n: Int) -> ArraySlice<UInt8>? {
            guard n >= 0, s.count >= n else { return nil }
            defer { s = s.dropFirst(n) }
            return s.prefix(n)
        }
        mutating func skip(_ n: Int) -> Bool { take(n) != nil }
        mutating func u8() -> Int? { take(1).map { Int($0.first!) } }
        mutating func u16() -> Int? { take(2).map { Int($0.first!) << 8 | Int($0.last!) } }
    }
}

/// Joins the first segments of outgoing TLS connections until the hello is readable,
/// then forgets the bytes. Bounded in flows, bytes and time.
public struct HelloAssembler {
    private struct Flow { var next: UInt32; var data: [UInt8]; var pending: [UInt32: ArraySlice<UInt8>] = [:]; var started: Double }
    private var flows: [FlowKey: Flow] = [:]
    private let maxFlows = 256, maxAge = 10.0, maxPending = 16
    public init() {}
    public var isEmpty: Bool { flows.isEmpty }

    /// Feed a payload. Returns the details once the hello is complete.
    public mutating func feed(_ key: FlowKey, seq: UInt32, payload: ArraySlice<UInt8>, now: Double) -> HelloInfo? {
        guard !payload.isEmpty else { return nil }
        var flow: Flow
        if let f = flows[key], now - f.started < maxAge { flow = f }
        else {
            // Only a payload that looks like the start of a handshake opens a flow.
            guard payload.first == 0x16, payload.count < 2 || payload[payload.startIndex + 1] == 3 else {
                flows[key] = nil
                return nil
            }
            if flows.count >= maxFlows {
                flows = flows.filter { now - $0.value.started < maxAge }
                if flows.count >= maxFlows, let oldest = flows.min(by: { $0.value.started < $1.value.started })?.key { flows[oldest] = nil }
            }
            flow = Flow(next: seq, data: [], started: now)
        }
        if flow.pending.count < maxPending { flow.pending[seq] = payload }
        // Append whatever is now contiguous; sequence arithmetic wraps on purpose.
        var moved = true
        while moved {
            moved = false
            for (s, seg) in flow.pending {
                let ahead = Int32(bitPattern: s &- flow.next)
                if ahead > 0 { continue }
                flow.pending[s] = nil
                let skip = -Int(ahead)
                if skip < seg.count {
                    flow.data += seg.dropFirst(skip)
                    flow.next = flow.next &+ UInt32(seg.count - skip)
                }
                moved = true
                break
            }
        }
        switch ClientHello.parse(flow.data) {
        case .needMore where flow.data.count < ClientHello.maxBytes:
            flows[key] = flow
            return nil
        case .hello(let info):
            flows[key] = nil
            return info
        default:
            flows[key] = nil
            return nil
        }
    }
}
