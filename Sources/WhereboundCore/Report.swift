// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// One week in numbers, worked out on this Mac from saved history.
public struct PrivacyReport: Equatable, Sendable {
    public struct Line: Equatable, Identifiable, Sendable {
        public let title: String, detail: String, amount: Int64
        public var id: String { title + "\u{1}" + detail }
    }
    public let from: Date, to: Date
    public let apps: Int, sites: Int, connections: Int
    public let received: Int64, sent: Int64
    /// Ad and analytics sites by number of connections, with the apps behind them.
    public let trackers: [Line]
    public let uploads: [Line]
    public let new: [Line]
    public let newCount: Int
    public let look: [Line]
    /// Saving began within this period, so nearly everything counts as new.
    public let firstWeek: Bool
    public var isEmpty: Bool { connections == 0 }

    public init(from: Date, to: Date, visits: [Visit], new fresh: [Visit], firstWeek: Bool = false) {
        self.firstWeek = firstWeek
        self.from = from; self.to = to
        apps = Set(visits.map(\.app)).count; sites = Set(visits.map(\.site)).count
        connections = visits.reduce(0) { $0 + $1.connections }
        received = visits.reduce(0) { $0 + $1.received }; sent = visits.reduce(0) { $0 + $1.sent }
        func names(_ v: [Visit]) -> String { let a = Set(v.map(\.who)).sorted(); return a.prefix(4).joined(separator: ", ") + (a.count > 4 ? " and \(a.count - 4) more" : "") }
        func top(_ l: [Line], _ n: Int = 10) -> [Line] { Array(l.sorted { a, b in a.amount == b.amount ? a.id < b.id : a.amount > b.amount }.prefix(n)) }
        func count(_ v: [Visit]) -> Int64 { Int64(v.reduce(0) { $0 + $1.connections }) }

        let tracking = visits.filter { $0.purpose == .ads || $0.purpose == .telemetry }
        trackers = top(Dictionary(grouping: tracking) { $0.site }.map { site, v in Line(title: site, detail: names(v), amount: count(v)) })

        let bySite = Dictionary(grouping: visits) { HistoryStore.pair($0.who, $0.site) }.values
        let sends: [Line] = bySite.map { v in Line(title: v[0].who, detail: v[0].site, amount: v.reduce(0) { $0 + $1.sent }) }
        uploads = top(sends.filter { $0.amount >= 1_000_000 })

        newCount = Set(fresh.map { HistoryStore.pair($0.who, $0.site) }).count
        let places: [Line] = Dictionary(grouping: fresh) { $0.who }.map { who, v in
            let s: [String] = Set(v.map(\.site)).sorted()
            let more = s.count > 5 ? " and \(s.count - 5) more" : ""
            return Line(title: who, detail: s.prefix(5).joined(separator: ", ") + more, amount: Int64(s.count))
        }
        new = top(places)

        let odd = Dictionary(grouping: visits.filter(\.look)) { HistoryStore.pair($0.who, $0.destination) }.values
        look = top(odd.map { v in Line(title: v[0].who, detail: v[0].destination, amount: count(v)) }, 20)
    }

    /// Plain Markdown, written only when the user exports it.
    public func text() -> String {
        func bytes(_ n: Int64) -> String { ByteCountFormatter.string(fromByteCount: n, countStyle: .file) }
        // Names come from the network, so they must not turn into links or formatting.
        func safe(_ s: String) -> String {
            var out = ""
            for ch in s { if "\\`*_[]<>#|!".contains(ch) { out.append("\\") }; out.append(ch) }
            return out
        }
        func list(_ title: String, _ lines: [Line], _ amount: (Line) -> String) -> String {
            var out = "## \(title)\n\n"
            if lines.isEmpty { out += "None.\n" }
            for l in lines { out += "- \(safe(l.title)): \(safe(l.detail)) (\(amount(l)))\n" }
            return out + "\n"
        }
        let d = Date.FormatStyle(date: .abbreviated, time: .omitted)
        var out = "# Wherebound privacy report\n\n"
        out += "\(from.formatted(d)) to \(to.formatted(d)). \(apps) apps, \(sites) sites, \(connections) connections, \(bytes(received)) received, \(bytes(sent)) sent.\n\n"
        out += list("Ads and analytics", trackers) { "\($0.amount) connections" }
        out += list("Biggest uploads", uploads) { bytes($0.amount) }
        out += list("New destinations: \(newCount)" + (firstWeek ? " (history began this week, so most count as new)" : ""), new) { "\($0.amount) new" }
        out += list("Was worth a look", look) { "\($0.amount) connections" }
        return out + "Purposes are judged by fixed rules, so some trackers are missing and some labels may be wrong.\n"
    }
}

extension HistoryStore {
    public func report(from: Date, to: Date) throws -> PrivacyReport {
        let a = from.timeIntervalSince1970, b = to.timeIntervalSince1970
        return PrivacyReport(from: from, to: to, visits: try totals(since: a, until: b, limit: 200_000), new: try totals(since: a, until: b, new: true, limit: 200_000), firstWeek: (try began() ?? b) >= a)
    }
}
extension Recorder {
    public func report(from: Date, to: Date) async -> PrivacyReport? { await read { try $0.report(from: from, to: to) } }
}
