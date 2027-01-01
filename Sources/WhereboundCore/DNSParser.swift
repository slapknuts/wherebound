// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

public struct DNSMessage: Equatable, Sendable {
    public let id: UInt16
    public let isResponse: Bool
    /// The name originally asked for, cleaned.
    public let question: String
    /// Addresses that belong to the question, CNAMEs followed.
    public let addresses: [IPAddress]
}

/// Reads plain DNS. Input is hostile: every read is bounds-checked, compression
/// pointers may only go backwards, and the record count is capped.
public enum DNSParser {
    private static let maxRecords = 128

    public static func parse(_ p: [UInt8]) -> DNSMessage? {
        func u16(_ i: Int) -> Int? { i >= 0 && i + 2 <= p.count ? Int(p[i]) << 8 | Int(p[i + 1]) : nil }
        guard p.count >= 12, let id = u16(0), let flags = u16(2), u16(4) == 1, let answers = u16(6) else { return nil }
        let isResponse = flags & 0x8000 != 0
        guard flags & 0x7800 == 0 else { return nil } // standard queries only
        var i = 12
        guard let question = name(p, &i), let type = u16(i), let cls = u16(i + 2),
              type == 1 || type == 28, cls & 0x7fff == 1 else { return nil }
        i += 4
        var records: [(owner: String, ip: IPAddress)] = []
        var cnames: [String: String] = [:]
        // Keep what was read before a truncated or broken record; each one stands alone.
        if isResponse, flags & 0x000f == 0 {
            for _ in 0..<min(answers, maxRecords) {
                guard let owner = name(p, &i), let t = u16(i), let c = u16(i + 2), let len = u16(i + 8) else { break }
                let start = i + 10
                guard start + len <= p.count else { break }
                if c == 1 {
                    if (t == 1 && len == 4) || (t == 28 && len == 16), let ip = IPAddress(bytes: p[start..<start + len]) {
                        records.append((owner, ip))
                    } else if t == 5 {
                        var j = start
                        if let target = name(p, &j), j == start + len { cnames[owner] = target }
                    }
                }
                i = start + len
            }
        }
        // Only accept addresses whose owner is reachable from the question.
        var chain: Set<String> = [question], at = question
        while let next = cnames[at], chain.insert(next).inserted { at = next }
        var ips: [IPAddress] = []
        for r in records where chain.contains(r.owner) && !ips.contains(r.ip) { ips.append(r.ip) }
        return DNSMessage(id: UInt16(id), isResponse: isResponse, question: question, addresses: ips)
    }

    /// Reads a name at `i` and moves `i` past it. A pointer must land before the
    /// stretch of labels it sits in, so positions only shrink and a loop cannot form.
    private static func name(_ p: [UInt8], _ i: inout Int) -> String? {
        var labels: [String] = [], at = i, stretch = i, end: Int?, total = 0
        while true {
            guard at < p.count else { return nil }
            let n = Int(p[at])
            if n == 0 { at += 1; break }
            switch n & 0xc0 {
            case 0x00:
                guard at + 1 + n <= p.count else { return nil }
                total += n + 1
                guard total <= 254 else { return nil }
                labels.append(String(decoding: p[at + 1..<at + 1 + n], as: UTF8.self))
                at += 1 + n
            case 0xc0:
                guard at + 1 < p.count else { return nil }
                let target = (n & 0x3f) << 8 | Int(p[at + 1])
                guard target >= 12, target < stretch else { return nil }
                if end == nil { end = at + 2 }
                at = target
                stretch = target
            default: return nil
            }
        }
        i = end ?? at
        // A label holding a dot would change the name's meaning once joined.
        guard !labels.contains(where: { $0.contains(".") }) else { return nil }
        return Hostname.clean(labels.joined(separator: "."))
    }
}
