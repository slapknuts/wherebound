// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// Turns live connections into hourly totals and notices first contacts.
/// Writes to disk twice a minute at most.
public final class Recorder: @unchecked Sendable {
    public let queue = DispatchQueue(label: "wherebound.history", qos: .utility)
    private var store: HistoryStore?
    private let file: URL
    private var keep = true, days = 30
    private var alerts = AlertSettings()
    private var desk = AlertDesk()
    private var seen: [Connection.ID: (received: UInt64, sent: UInt64, name: String, look: Bool)] = [:]
    private var expected: ExpectedStore?
    /// Pairs already considered for a "worth a look" alert since Wherebound opened.
    private var saidOdd: Set<String> = []
    private var pending: [String: Visit] = [:]
    private var known: Set<String> = []
    private var newKnown: [(who: String, site: String, first: Double)] = []
    private var lastFlush = 0.0, lastPrune = 0.0
    /// Called on `queue`.
    public var onAlert: ((AlertMessage) -> Void)?
    public var onProblem: ((String) -> Void)?

    public init(file: URL) { self.file = file }

    public func configure(keep: Bool, days: Int, alerts: AlertSettings) {
        queue.async {
            if self.keep && !keep { self.pending = [:] }
            self.keep = keep; self.days = max(1, days); self.alerts = alerts; self.lastPrune = 0
            self.openIfNeeded()
        }
    }

    /// Connections the user marked as expected never cause a "worth a look" alert.
    public func setExpected(_ e: ExpectedStore) { queue.async { self.expected = e } }

    private var wanted: Bool { keep || alerts.on }

    private func openIfNeeded() {
        guard wanted, store == nil else { return }
        do { let s = try HistoryStore(file: file); known = try s.knownPairs(); store = s } catch { onProblem?(error.localizedDescription) }
    }

    /// `live` is everything open now; `ended` closed since the last call.
    public func record(live: [Connection], ended: [Connection], now: Double) {
        queue.async { self.take(live: live, ended: ended, now: now) }
    }

    func take(live: [Connection], ended: [Connection], now: Double) {
        guard wanted, store != nil else { return }
        for c in live { note(c, final: false, now: now) }
        for c in ended { note(c, final: true, now: now); seen[c.id] = nil }
        if seen.count > live.count + 500 { let open = Set(live.map(\.id)); seen = seen.filter { open.contains($0.key) } }
        if now - lastFlush >= 30 { flush(now: now) }
        if let m = desk.due(settings: alerts, now: Date(timeIntervalSince1970: now)) { onAlert?(m) }
    }

    private func note(_ c: Connection, final: Bool, now: Double) {
        // Connections inside the home or Tailscale network are never saved.
        guard !c.isLocal else { return }
        // Give a new connection a moment to get its name, so it isn't filed under a bare address.
        guard final || c.name.source >= .dns || now - c.firstSeen > 12 else { return }
        let old = seen[c.id], received = c.bytesIn ?? 0, sent = c.bytesOut ?? 0
        // Most connections are idle at any moment; they cost nothing here.
        if let old, old.received == received, old.sent == sent, old.name == c.name.name, old.look == c.assessment.worthALook { return }
        var v = Visit(c, now: now)
        v.first = old == nil ? c.firstSeen : now
        v.connections = old == nil ? 1 : 0
        func grown(_ a: UInt64, _ b: UInt64) -> Int64 { Int64(clamping: a >= b ? a - b : a) }
        v.received = grown(received, old?.received ?? 0); v.sent = grown(sent, old?.sent ?? 0)
        seen[c.id] = (received, sent, c.name.name, v.look)
        if keep { if pending[v.id] == nil { pending[v.id] = v } else { pending[v.id]!.add(v) } }
        let pair = HistoryStore.pair(v.who, v.site)
        let isNew = known.insert(pair).inserted, time = Date(timeIntervalSince1970: now)
        if isNew { newKnown.append((v.who, v.site, now)) }
        // It can turn odd long after the first contact.
        let odd = v.look && alerts.on && time >= alerts.learnUntil && expected?.contains(c) != true && saidOdd.insert(pair).inserted
        if isNew || odd { desk.add(FirstContact(app: v.app, who: v.who, site: v.site, look: odd, new: isNew), settings: alerts, now: time) }
    }

    func flush(now: Double) {
        lastFlush = now
        guard let store else { return }
        do {
            try store.add(pending.values, known: newKnown)
            pending = [:]; newKnown = []
            if now - lastPrune > 3600 { lastPrune = now; try store.prune(days: days, now: now) }
        } catch {
            onProblem?(error.localizedDescription)
            if pending.count > 20_000 { pending = [:] } // a full disk must not fill memory too
        }
    }

    public func totals(since: Double, matching q: String, new: Bool) async -> [Visit] {
        await read { try $0.totals(since: since, matching: q, new: new) } ?? []
    }

    func read<T: Sendable>(_ work: @escaping @Sendable (HistoryStore) throws -> T) async -> T? {
        await withCheckedContinuation { k in
            queue.async {
                self.flush(now: Date().timeIntervalSince1970)
                k.resume(returning: self.store.flatMap { try? work($0) })
            }
        }
    }

    /// Forgets everything, so alerts have to learn again.
    public func clear() async -> String? {
        await withCheckedContinuation { k in
            queue.async {
                self.pending = [:]; self.newKnown = []; self.known = []; self.saidOdd = []; self.desk = AlertDesk()
                do {
                    if let s = self.store { try s.clear() } else if FileManager.default.fileExists(atPath: self.file.path) { try HistoryStore(file: self.file).clear() }
                    k.resume(returning: nil)
                } catch { k.resume(returning: error.localizedDescription) }
            }
        }
    }

    public func finish() { queue.sync { if store != nil { flush(now: Date().timeIntervalSince1970) } } }
}
