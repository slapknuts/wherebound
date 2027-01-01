// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CSystem
import Foundation

/// Offline "who owns this address" table, from iptoasn.com (public domain, PDDL 1.0).
/// Columns: range_start, range_end, AS number, country, description, tab-separated.
public final class ASNTable: @unchecked Sendable { // immutable after init
    private var v4: [(start: UInt32, end: UInt32, owner: UInt32)] = []
    private var v6: [(start: IPAddress, end: IPAddress, owner: UInt32)] = []
    private var owners: [String] = []
    public var count: Int { v4.count + v6.count }

    public static let downloadURL = URL(string: "https://iptoasn.com/data/ip2asn-combined.tsv.gz")!
    static let maxBytes = 256 * 1024 * 1024

    /// Reads a gzip or plain file. Nil if it cannot be read or holds no usable rows.
    public init?(file: URL) {
        guard let gz = gzopen(file.path, "rb") else { return nil }
        defer { gzclose(gz) }
        var index: [String: UInt32] = [:], rest: [UInt8] = [], total = 0
        var buffer = [UInt8](repeating: 0, count: 1 << 18)
        while true {
            let n = Int(gzread(gz, &buffer, UInt32(buffer.count)))
            if n < 0 { return nil }
            if n == 0 { break }
            total += n
            guard total <= Self.maxBytes else { return nil }
            rest += buffer[0..<n]
            var from = 0
            while let nl = rest[from...].firstIndex(of: 10) {
                add(rest[from..<nl], &index)
                from = nl + 1
            }
            rest.removeFirst(from)
            guard rest.count < 1 << 16 else { return nil }
        }
        var status: Int32 = 0
        _ = gzerror(gz, &status)
        guard status == Z_OK || status == Z_STREAM_END else { return nil } // cut short
        add(rest[...], &index)
        guard count > 0 else { return nil }
        v4.sort { $0.start < $1.start }
        v6.sort { $0.start < $1.start }
    }

    private func add(_ line: ArraySlice<UInt8>, _ index: inout [String: UInt32]) {
        let f = line.split(separator: 9, maxSplits: 4, omittingEmptySubsequences: false)
        guard f.count == 5, !f[2].elementsEqual([48]) else { return } // AS 0 means "not routed"
        guard let a = IPAddress(String(decoding: f[0], as: UTF8.self)), let b = IPAddress(String(decoding: f[1], as: UTF8.self)),
              a.isV6 == b.isV6, a <= b else { return }
        let text = String(String(decoding: f[4], as: UTF8.self).filter { !$0.isNewline && $0.isASCII }.prefix(120))
        guard !text.isEmpty else { return }
        let id = index[text] ?? { owners.append(text); let i = UInt32(owners.count - 1); index[text] = i; return i }()
        if a.isV6 { v6.append((a, b, id)) }
        else { v4.append((UInt32(a.lo), UInt32(b.lo), id)) }
    }

    public func owner(of ip: IPAddress) -> String? {
        if ip.isV6 { return Self.find(v6, ip, \.start, \.end).map { owners[Int(v6[$0].owner)] } }
        return Self.find(v4, UInt32(ip.lo), \.start, \.end).map { owners[Int(v4[$0].owner)] }
    }

    private static func find<Row, K: Comparable>(_ rows: [Row], _ key: K, _ start: (Row) -> K, _ end: (Row) -> K) -> Int? {
        var lo = 0, hi = rows.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if start(rows[mid]) <= key { lo = mid + 1 } else { hi = mid }
        }
        return lo > 0 && key <= end(rows[lo - 1]) ? lo - 1 : nil
    }

    /// "CLOUDFLARENET - Cloudflare, Inc." reads better as "Cloudflare, Inc."
    public static func friendly(_ raw: String) -> String {
        guard let r = raw.range(of: " - ") else { return raw }
        let tail = raw[r.upperBound...].trimmingCharacters(in: .whitespaces)
        return tail.isEmpty ? raw : tail
    }
}
