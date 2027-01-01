// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

public enum LinkType: Sendable { case ethernet, null, raw }

public struct DecodedPacket: Equatable, Sendable {
    public let proto: Proto
    public let source: Endpoint
    public let destination: Endpoint
    public let seq: UInt32
    public let payload: ArraySlice<UInt8>
}

/// Strips link, IP and TCP/UDP headers. Returns nil for anything odd or cut short.
public enum PacketDecoder {
    public static func decode(_ p: [UInt8], link: LinkType) -> DecodedPacket? {
        var at: Int
        switch link {
        case .ethernet:
            guard p.count >= 14 else { return nil }
            let type = Int(p[12]) << 8 | Int(p[13])
            guard type == 0x0800 || type == 0x86dd else { return nil }
            at = 14
        case .null: at = 4
        case .raw: at = 0
        }
        guard at < p.count else { return nil }
        let proto: UInt8, src: IPAddress?, dst: IPAddress?, end: Int
        switch p[at] >> 4 {
        case 4:
            let ihl = Int(p[at] & 0x0f) * 4
            guard ihl >= 20, at + ihl <= p.count else { return nil }
            let total = Int(p[at + 2]) << 8 | Int(p[at + 3])
            // Fragments carry no usable header; skip them.
            guard (Int(p[at + 6]) << 8 | Int(p[at + 7])) & 0x3fff == 0 else { return nil }
            proto = p[at + 9]
            src = IPAddress(bytes: p[at + 12..<at + 16]); dst = IPAddress(bytes: p[at + 16..<at + 20])
            // total is 0 when the network card does the segmenting.
            guard total == 0 || total >= ihl else { return nil }
            end = total == 0 ? p.count : min(p.count, at + total)
            at += ihl
        case 6:
            guard at + 40 <= p.count else { return nil }
            let len = Int(p[at + 4]) << 8 | Int(p[at + 5])
            proto = p[at + 6]
            src = IPAddress(bytes: p[at + 8..<at + 24]); dst = IPAddress(bytes: p[at + 24..<at + 40])
            end = len == 0 ? p.count : min(p.count, at + 40 + len)
            at += 40
        default: return nil
        }
        guard let src, let dst, at + 8 <= end else { return nil }
        let sport = UInt16(p[at]) << 8 | UInt16(p[at + 1]), dport = UInt16(p[at + 2]) << 8 | UInt16(p[at + 3])
        let s = Endpoint(ip: src, port: sport), d = Endpoint(ip: dst, port: dport)
        switch proto {
        case 17:
            return DecodedPacket(proto: .udp, source: s, destination: d, seq: 0, payload: p[at + 8..<end])
        case 6:
            guard at + 20 <= end else { return nil }
            let header = Int(p[at + 12] >> 4) * 4
            guard header >= 20, at + header <= end else { return nil }
            let seq = p[at + 4..<at + 8].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            return DecodedPacket(proto: .tcp, source: s, destination: d, seq: seq, payload: p[at + header..<end])
        default: return nil
        }
    }
}

public enum CaptureEvent: Equatable, Sendable {
    case dns(name: String, addresses: [IPAddress])
    case hello(FlowKey, HelloInfo)
    /// The key has the packet's sender as "local"; the receiver may be this Mac instead.
    case wire(FlowKey, WireEvent)
}

/// Turns packets into names. Keeps names and addresses only, never contents.
public struct PacketReader {
    private struct Query: Hashable { let client: Endpoint; let server: IPAddress; let id: UInt16 }
    private var queries: [Query: (name: String, at: Double)] = [:]
    private var hellos = HelloAssembler()
    /// Packets examined per flow. After a few, a flow's contents are left alone.
    private var looked: [FlowKey: Int] = [:]
    public init() {}

    public mutating func read(_ bytes: [UInt8], link: LinkType, now: Double) -> CaptureEvent? {
        guard let p = PacketDecoder.decode(bytes, link: link) else { return nil }
        switch p.proto {
        case .udp:
            if p.destination.port == 443 {
                let key = FlowKey(proto: .udp, local: p.source, remote: p.destination)
                return look(key) && WireParser.isQUIC(p.payload) ? .wire(key, .quic) : nil
            }
            guard p.source.port == 53 || p.destination.port == 53, let m = DNSParser.parse(Array(p.payload)) else { return nil }
            if !m.isResponse {
                if queries.count >= 4096 { queries = queries.filter { now - $0.value.at < 15 } }
                if queries.count >= 4096 { queries.removeAll() }
                queries[Query(client: p.source, server: p.destination.ip, id: m.id)] = (m.question, now)
                return nil
            }
            // Accept an answer only if this exact question was seen going out, so a
            // stray or forged reply cannot put a false name on an address.
            guard let q = queries.removeValue(forKey: Query(client: p.destination, server: p.source.ip, id: m.id)),
                  q.name == m.question, now - q.at < 30, !m.addresses.isEmpty else { return nil }
            return .dns(name: m.question, addresses: m.addresses)
        case .tcp:
            let key = FlowKey(proto: .tcp, local: p.source, remote: p.destination)
            if p.destination.port == 443 || p.payload.first == 0x16, let info = hellos.feed(key, seq: p.seq, payload: p.payload, now: now) { return .hello(key, info) }
            guard !p.payload.isEmpty, p.payload.first != 0x16, let event = WireParser.parse(p.payload), look(key) else { return nil }
            return .wire(key, event)
        }
    }

    private mutating func look(_ key: FlowKey) -> Bool {
        if looked.count >= 4096 { looked.removeAll() }
        looked[key, default: 0] += 1
        return looked[key]! <= 4
    }
}
