// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

public enum BlockTarget: Hashable, Codable, Sendable, CustomStringConvertible {
    case name(String)
    case ip(String)
    public var description: String { switch self { case .name(let s), .ip(let s): s } }
}

public struct BlockEntry: Codable, Identifiable, Equatable, Sendable {
    public var target: BlockTarget
    /// Public addresses written along with a name, oldest first.
    public var addresses: [String]
    public var created: Date
    /// The user confirmed a warning about Tailscale or Apple.
    public var confirmedCritical: Bool
    /// When the block ends by itself. Neither set means it stays until removed.
    public var expires: Date?
    /// The start-up of this Mac it belongs to; it ends with the next one.
    public var bootSession: String?
    /// The profiles it applies in. Nil means all of them.
    public var profiles: [String]?
    public func applies(in profile: String) -> Bool { profiles?.contains(profile) ?? true }
    public var isTimed: Bool { expires != nil || bootSession != nil }
    public var id: BlockTarget { target }

    public init(target: BlockTarget, addresses: [String], created: Date, confirmedCritical: Bool, length: BlockLength = .forever) {
        self.target = target; self.addresses = addresses; self.created = created; self.confirmedCritical = confirmedCritical
        length.apply(to: &self, now: created)
    }
}

public enum BlockLength: Equatable, Sendable {
    case forever, until(Date), restart(String)

    public static func hours(_ n: Double, from now: Date = Date()) -> Self { .until(now.addingTimeInterval(n * 3600)) }
    public static func tomorrow(from now: Date = Date(), calendar: Calendar = .current) -> Self {
        .until(calendar.date(byAdding: .day, value: 1, to: calendar.startOfDay(for: now)) ?? now.addingTimeInterval(86_400))
    }
    public static func untilRestart() -> Self { .restart(Boot.session) }

    func apply(to e: inout BlockEntry, now: Date) {
        switch self {
        case .forever: e.expires = nil; e.bootSession = nil
        case .until(let d): e.expires = d; e.bootSession = nil
        case .restart(let s): e.expires = nil; e.bootSession = s
        }
    }
}

/// A new value every time the Mac starts. Unlike the start time, it does not move when the clock is corrected.
public enum Boot {
    public static let session: String = {
        var size = 0
        sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0)
        var b = [CChar](repeating: 0, count: size + 1)
        return size > 0 && sysctlbyname("kern.bootsessionuuid", &b, &size, nil, 0) == 0 ? String(cString: b) : "unknown"
    }()
}

public enum BlockRefusal: Error, Equatable, LocalizedError {
    case notBlockable(String)
    case needsConfirmation(String)
    public var errorDescription: String? {
        switch self { case .notBlockable(let m), .needsConfirmation(let m): m }
    }
}

public enum EngineStatus: Equatable, Sendable {
    case active
    /// Blocks are saved but nothing enforces them yet.
    case waiting(String)
}

/// What the app needs from anything that can block.
public protocol BlockingEngine: AnyObject {
    var entries: [BlockEntry] { get }
    var importedCount: Int { get }
    func status() -> EngineStatus
    func block(_ target: BlockTarget, addresses: Set<IPAddress>, apps: Set<String>, confirmed: Bool, length: BlockLength, onlyIn profile: String?) throws
    func unblock(_ target: BlockTarget) throws
    /// Removes blocks whose time is over. Returns what was removed.
    func removeExpired(now: Date, boot: String) throws -> [BlockEntry]
    /// New addresses for a name. `names` gives every name seen on an address.
    func observe(name: String, addresses: [IPAddress], names: (IPAddress) -> [String])
}

/// One program or service that can enforce the list. Each lives in its own file.
public protocol Blocker: AnyObject {
    /// Makes the blocker enforce exactly these, leaving anything it has from elsewhere alone.
    /// May finish later; `status` tells how it went.
    func deliver(_ entries: [BlockEntry], imported: [String]) throws
    func status() -> EngineStatus
    /// Why this blocker can't block a target, or nil.
    func refusal(_ target: BlockTarget) -> String?
}
extension Blocker { public func refusal(_ target: BlockTarget) -> String? { nil } }

/// Keeps the user's blocks, checks every one, and hands them to the chosen blocker.
/// Call it from one queue only.
public final class ListEngine: BlockingEngine {
    struct State: Codable { var entries: [BlockEntry] = []; var imported: [String] = [] }
    private var state = State()
    private let stateFile: URL
    public private(set) var blocker: Blocker
    /// Set when the saved state could not be read, so it is never overwritten by accident.
    public private(set) var problem: String?
    private let maxAddresses = 400
    /// The blocker missed the last change; it is sent again with the next check.
    private var undelivered = false

    /// Only blocks of this profile are handed to the blocker. The others stay saved.
    public private(set) var profile = "default"
    private func active(_ s: State) -> [BlockEntry] { s.entries.filter { $0.applies(in: profile) } }

    public func switchProfile(_ id: String) throws {
        guard id != profile else { return }
        guard problem == nil else { profile = id; return }
        let old = profile
        profile = id
        undelivered = true
        // On failure the old profile stays active, and its blocks are sent again with the next check.
        do { try blocker.deliver(active(state), imported: state.imported) } catch { profile = old; throw error }
        undelivered = false
    }

    /// Changes only when a block ends, never where it applies.
    public func setLength(_ target: BlockTarget, _ length: BlockLength) throws {
        var next = state
        guard let i = next.entries.firstIndex(where: { $0.target == target }) else { return }
        length.apply(to: &next.entries[i], now: Date())
        try commit(next)
    }

    /// Nil puts the block in every profile.
    public func setProfiles(_ target: BlockTarget, _ ids: [String]?) throws {
        var next = state
        guard let i = next.entries.firstIndex(where: { $0.target == target }) else { return }
        next.entries[i].profiles = ids
        try commit(next)
    }

    public init(directory: URL, blocker: Blocker, profile: String = "default") throws {
        self.profile = profile
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        stateFile = directory.appendingPathComponent("blocks.json")
        self.blocker = blocker
        if FileManager.default.fileExists(atPath: stateFile.path) {
            do { state = try JSONDecoder().decode(State.self, from: Data(contentsOf: stateFile)) }
            catch { problem = "Saved blocks could not be read (\(stateFile.path)). Nothing was changed." }
        }
    }

    /// Moves every block to another blocker. The old one stops enforcing them; the saved blocks stay.
    public func use(_ next: Blocker) throws {
        if let problem { throw BlockRefusal.notBlockable(problem) }
        try next.deliver(active(state), imported: state.imported)
        do { try blocker.deliver([], imported: []) } catch {
            try? next.deliver([], imported: [])
            throw error
        }
        blocker = next
    }

    /// Sends the saved blocks again, for a blocker that is not on this Mac.
    public func redeliver() throws { if problem == nil { try blocker.deliver(active(state), imported: state.imported) } }

    public var entries: [BlockEntry] { state.entries }
    public var importedCount: Int { state.imported.count }
    public func status() -> EngineStatus { blocker.status() }

    public static func criticalReason(_ target: BlockTarget, addresses: Set<IPAddress>, apps: Set<String>) -> String? {
        if case .name(let n) = target, let r = Hostname.criticalReason(n) { return r }
        if let a = addresses.first(where: \.isApple) {
            return "\(a) is one of Apple's own addresses. Blocking it can break updates, iCloud, notifications or app launches."
        }
        if apps.contains(where: { $0.localizedCaseInsensitiveContains("tailscale") }) {
            return "Tailscale is using this destination. Blocking it can cut off remote access to this Mac."
        }
        return nil
    }

    /// The one gate for everything that reaches the file.
    static func line(_ raw: String) -> String? {
        if let ip = IPAddress(raw) { return ip.isPublic ? ip.description : nil }
        return Hostname.blockable(raw)
    }

    public func block(_ target: BlockTarget, addresses: Set<IPAddress>, apps: Set<String>, confirmed: Bool, length: BlockLength = .forever, onlyIn profile: String? = nil) throws {
        guard let text = Self.line(target.description) else {
            throw BlockRefusal.notBlockable("\(target) is a local, private or reserved destination, so Wherebound won't block it.")
        }
        let clean: BlockTarget = IPAddress(text) == nil ? .name(text) : .ip(text)
        if let no = blocker.refusal(clean) { throw BlockRefusal.notBlockable(no) }
        var ips = addresses.filter(\.isPublic)
        if let own = IPAddress(text) { ips.insert(own) }
        if !confirmed, let reason = Self.criticalReason(clean, addresses: ips, apps: apps) {
            throw BlockRefusal.needsConfirmation(reason)
        }
        var next = state
        let list = clean == .ip(text) ? [] : ips.sorted().map(\.description)
        if let i = next.entries.firstIndex(where: { $0.target == clean }) {
            next.entries[i].addresses += list.filter { !next.entries[i].addresses.contains($0) }
            next.entries[i].confirmedCritical = next.entries[i].confirmedCritical || confirmed
            // The latest choice counts, so a lasting block can become a timed one and back.
            length.apply(to: &next.entries[i], now: Date())
            // Blocking again never makes a block cover fewer profiles.
            if let p = profile, let old = next.entries[i].profiles { next.entries[i].profiles = old.contains(p) ? old : old + [p] } else { next.entries[i].profiles = nil }
        } else {
            var e = BlockEntry(target: clean, addresses: list, created: Date(), confirmedCritical: confirmed, length: length)
            e.profiles = profile.map { [$0] }
            next.entries.append(e)
        }
        try commit(next)
    }

    public func unblock(_ target: BlockTarget) throws {
        var next = state
        next.entries.removeAll { $0.target == target }
        try commit(next)
    }

    public func removeExpired(now: Date = Date(), boot: String = Boot.session) throws -> [BlockEntry] {
        guard problem == nil else { return [] }
        let over = state.entries.filter { e in e.expires.map { $0 <= now } ?? false || e.bootSession.map { $0 != boot } ?? false }
        guard !over.isEmpty || undelivered else { return [] }
        var next = state
        next.entries.removeAll { e in over.contains { $0.target == e.target } }
        try commit(next)
        return over
    }

    /// Puts one target back to how it was: an earlier entry, or not blocked. For Undo.
    public func restore(_ target: BlockTarget, to entry: BlockEntry?) throws {
        var next = state
        next.entries.removeAll { $0.target == target }
        if let entry { next.entries.append(entry) }
        try commit(next)
    }

    public func observe(name: String, addresses: [IPAddress], names: (IPAddress) -> [String]) {
        guard let i = state.entries.firstIndex(where: { $0.target == .name(name) }) else { return }
        var next = state
        for ip in addresses where ip.isPublic && !next.entries[i].addresses.contains(ip.description) {
            // A blocked site could point its name at someone else's address. Never
            // follow it onto Apple or Tailscale unless the user accepted that.
            if !next.entries[i].confirmedCritical,
               ip.isApple || names(ip).contains(where: { Hostname.criticalReason($0) != nil }) { continue }
            next.entries[i].addresses.append(ip.description)
        }
        guard next.entries[i] != state.entries[i] else { return }
        let extra = next.entries[i].addresses.count - maxAddresses
        if extra > 0 { next.entries[i].addresses.removeFirst(extra) }
        do { try commit(next) } catch { problem = "The block list could not be updated: \(error.localizedDescription)" }
    }

    /// Brings over lines from a list LuLu already uses. Returns how many were kept and skipped.
    public func importLines(_ text: String) throws -> (kept: Int, skipped: Int) {
        var next = state, known = Set(state.imported), kept = 0, skipped = 0
        for raw in text.split(whereSeparator: \.isNewline) {
            let entry = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0].trimmingCharacters(in: .whitespaces)
            if entry.isEmpty { continue }
            guard let line = Self.line(entry), Hostname.criticalReason(line) == nil, IPAddress(line)?.isApple != true else { skipped += 1; continue }
            if known.insert(line).inserted { next.imported.append(line); kept += 1 }
        }
        try commit(next)
        return (kept, skipped)
    }

    private func commit(_ next: State) throws {
        if let problem { throw BlockRefusal.notBlockable(problem) }
        // State first: if delivery fails, the next commit repairs it.
        try JSONEncoder().encode(next).write(to: stateFile, options: .atomic)
        state = next
        undelivered = true
        try blocker.deliver(active(next), imported: next.imported)
        undelivered = false
    }
}
