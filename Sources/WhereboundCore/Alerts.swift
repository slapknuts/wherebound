// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

public enum AlertLevel: String, Codable, CaseIterable, Identifiable, Sendable {
    case everything, worthALook, nothing
    public var id: String { rawValue }
    public var title: String { switch self { case .everything: "Every new place"; case .worthALook: "Only if worth a look"; case .nothing: "No alerts" } }
}

public struct AlertSettings: Codable, Equatable, Sendable {
    public var on = false
    /// Set by the active profile.
    public var level: AlertLevel? = nil
    /// Until then everything new is learned without a word.
    public var learnUntil = Date.distantPast
    public var dailyCap = 20
    public var muted: Set<String> = []
    /// A browser meets new sites all day, so browsers are quiet unless asked for.
    public var muteBrowsers = true
    public init() {}
    public func isMuted(_ app: String) -> Bool { muted.contains(app) || muteBrowsers && PurposeEngine.standard.isBrowser(app) }
}

public struct FirstContact: Equatable, Sendable {
    public let app: String, who: String, site: String, look: Bool, new: Bool
    public init(app: String, who: String, site: String, look: Bool = false, new: Bool = true) { self.app = app; self.who = who; self.site = site; self.look = look; self.new = new }
}

public struct AlertMessage: Equatable, Sendable { public let title: String, body: String, search: String }

/// Decides what to say and when. Holds no clock and sends nothing itself.
public struct AlertDesk {
    public static let batchSeconds = 20.0
    private var waiting: [FirstContact] = []
    private var since = 0.0
    private var day = Date.distantPast
    public private(set) var sentToday = 0
    public init() {}

    public mutating func add(_ c: FirstContact, settings s: AlertSettings, now: Date) {
        guard s.on, s.level != .nothing, s.level == .worthALook ? c.look : c.new, now >= s.learnUntil, !s.isMuted(c.app), !waiting.contains(c) else { return }
        if waiting.isEmpty { since = now.timeIntervalSince1970 }
        if waiting.count < 500 { waiting.append(c) }
    }

    /// One message for everything that came in together, once the burst has settled.
    public mutating func due(settings s: AlertSettings, now: Date, calendar: Calendar = .current) -> AlertMessage? {
        guard !waiting.isEmpty, now.timeIntervalSince1970 - since >= Self.batchSeconds else { return nil }
        let batch = waiting.filter { !s.isMuted($0.app) }
        waiting = []
        let today = calendar.startOfDay(for: now)
        if today != day { day = today; sentToday = 0 }
        guard s.on, !batch.isEmpty, sentToday < s.dailyCap else { return nil }
        sentToday += 1
        var m = Self.message(batch, odd: s.level == .worthALook)
        if sentToday == s.dailyCap { m = AlertMessage(title: m.title, body: m.body + " This was the last alert for today. See Saved history for the rest.", search: m.search) }
        return m
    }

    static func message(_ b: [FirstContact], odd: Bool = false) -> AlertMessage {
        let who = Array(Set(b.map(\.who))).sorted(), sites = b.map(\.site)
        func list(_ a: [String]) -> String { a.prefix(3).joined(separator: ", ") + (a.count > 3 ? " and \(a.count - 3) more" : "") }
        let note = "It was not stopped."
        if odd {
            return AlertMessage(title: b.count == 1 ? "\(who[0]) has a connection worth a look" : "\(b.count) connections are worth a look",
                                body: "\(list(b.count == 1 ? sites : who)). Nothing was stopped.", search: b.count == 1 ? sites[0] : "")
        }
        if b.count == 1 { return AlertMessage(title: "\(who[0]) contacted a new place", body: "\(sites[0]). \(note)", search: sites[0]) }
        if who.count == 1 { return AlertMessage(title: "\(who[0]) contacted \(b.count) new places", body: "\(list(sites)). Nothing was stopped.", search: b[0].app) }
        return AlertMessage(title: "\(who.count) apps contacted \(b.count) new places", body: "\(list(who)). Nothing was stopped.", search: "")
    }
}
