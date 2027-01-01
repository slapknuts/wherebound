// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Foundation
import SystemConfiguration

public struct Profile: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var alerts: AlertLevel
    /// Networks where this profile is used, as keyed hashes of the router's identity.
    public var networks: [String]
    public init(id: String = UUID().uuidString, name: String, alerts: AlertLevel = .everything, networks: [String] = []) { self.id = id; self.name = name; self.alerts = alerts; self.networks = networks }
}

public enum NetworkID {
    /// macOS notes which router the current network has. Reading it needs no location permission.
    public static func current(key: Data) -> String? {
        func value(_ k: String) -> [String: Any]? { SCDynamicStoreCopyValue(nil, k as CFString) as? [String: Any] }
        var signatures: [String] = []
        if let main = value("State:/Network/Global/IPv4")?["PrimaryService"] as? String, let s = value("State:/Network/Service/\(main)/IPv4")?["NetworkSignature"] as? String { signatures.append(s) }
        // Behind a VPN the main service has no router; any other one will do.
        for k in (SCDynamicStoreCopyKeyList(nil, "State:/Network/Service/[^/]+/IPv4" as CFString) as? [String] ?? []).sorted() { if let s = value(k)?["NetworkSignature"] as? String { signatures.append(s) } }
        return signatures.lazy.compactMap { hash($0, key: key) }.first
    }

    /// Only a signature with the router's hardware address tells two "192.168.1.1" networks apart.
    static func hash(_ signature: String, key: Data) -> String? {
        guard let mac = signature.split(separator: ";").first(where: { $0.hasPrefix("IPv4.RouterHardwareAddress=") }), mac.count > 27 else { return nil }
        return HMAC<SHA256>.authenticationCode(for: Data(mac.lowercased().utf8), using: SymmetricKey(data: key)).map { String(format: "%02x", $0) }.joined()
    }
}

/// The profiles, which one is active, and what to do when the network changes.
public struct ProfileStore {
    private struct Saved: Codable { var profiles: [Profile]; var active: String; var key: Data }
    public enum Move: Equatable { case stay, use(String), offer(String) }
    private var saved: Saved
    private let file: URL
    private var network: String?

    public init(file: URL) {
        self.file = file
        if let d = try? Data(contentsOf: file), let s = try? JSONDecoder().decode(Saved.self, from: d), !s.profiles.isEmpty { saved = s } else {
            // An unreadable file is set aside, not overwritten.
            if FileManager.default.fileExists(atPath: file.path) { try? FileManager.default.moveItem(at: file, to: file.appendingPathExtension("unreadable-\(Int(Date().timeIntervalSince1970))")) }
            saved = Saved(profiles: [Profile(id: "default", name: "Default")], active: "default", key: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) })
        }
        if !saved.profiles.contains(where: { $0.id == saved.active }) { saved.active = saved.profiles[0].id }
    }

    public var profiles: [Profile] { saved.profiles }
    public var active: Profile { saved.profiles.first { $0.id == saved.active }! }
    public var key: Data { saved.key }

    /// Acts only when the network changed, so a choice made by hand is not undone.
    public mutating func see(_ now: String?) -> Move {
        // Offline for a moment, such as after sleep, is not another network.
        guard let now, now != network else { return .stay }
        network = now
        guard saved.profiles.count > 1 else { return .stay }
        if let p = saved.profiles.first(where: { $0.networks.contains(now) }) { return p.id == saved.active ? .stay : .use(p.id) }
        return .offer(now)
    }

    public mutating func activate(_ id: String) throws {
        guard saved.profiles.contains(where: { $0.id == id }) else { return }
        try change { $0.active = id }
    }
    /// A network belongs to one profile at a time.
    public mutating func assign(_ network: String, to id: String) throws {
        try change { s in for i in s.profiles.indices { s.profiles[i].networks.removeAll { $0 == network }; if s.profiles[i].id == id { s.profiles[i].networks.append(network) } } }
    }
    public mutating func put(_ p: Profile) throws { try change { s in if let i = s.profiles.firstIndex(where: { $0.id == p.id }) { s.profiles[i] = p } else { s.profiles.append(p) } } }
    /// The last and the active profile can't be removed.
    public mutating func remove(_ id: String) throws {
        guard saved.profiles.count > 1, id != saved.active else { return }
        try change { $0.profiles.removeAll { $0.id == id } }
    }

    private mutating func change(_ edit: (inout Saved) -> Void) throws {
        var next = saved
        edit(&next)
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(next).write(to: file, options: .atomic)
        chmod(file.path, 0o600)
        saved = next
    }
}
