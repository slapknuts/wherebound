// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

public enum NameSource: Int, Comparable, Sendable {
    case none, owner, reverseDNS, dns, tls
    public static func < (a: NameSource, b: NameSource) -> Bool { a.rawValue < b.rawValue }

    public var label: String {
        switch self {
        case .tls: "TLS"
        case .dns: "DNS"
        case .reverseDNS: "Reverse DNS"
        case .owner: "Owner only"
        case .none: "No name"
        }
    }
    public var explanation: String {
        switch self {
        case .tls: "The app named this server itself when it opened the secure connection."
        case .dns: "This Mac looked up this name and got this address. Shared servers can host other names too."
        case .reverseDNS: "The address's owner registered this name. It is often a generic server name, not the site."
        case .owner: "No name was seen. This is the company the address is registered to."
        case .none: "No name was seen for this address."
        }
    }
}

public struct ResolvedName: Equatable, Sendable {
    public var name: String
    public var source: NameSource
    public init(name: String, source: NameSource) { self.name = name; self.source = source }
}

/// Names seen per address. Not thread-safe; the collector owns it on one queue.
public struct NameStore {
    struct Seen { var first: Double; var last: Double }
    private var forward: [IPAddress: [String: Seen]] = [:]   // DNS and TLS names
    private var reverse: [IPAddress: String] = [:]
    private var byName: [String: Set<IPAddress>] = [:]
    private let maxIPs: Int, maxNames = 64

    public init(maxIPs: Int = 20_000) { self.maxIPs = maxIPs }

    public mutating func add(name: String, ip: IPAddress, now: Double) {
        if forward[ip] == nil, forward.count >= maxIPs { evict() }
        var names = forward[ip] ?? [:]
        if names[name] == nil, names.count >= maxNames, let old = names.min(by: { $0.value.last < $1.value.last })?.key {
            names[old] = nil
            unlink(old, ip)
        }
        names[name] = Seen(first: names[name]?.first ?? now, last: now)
        forward[ip] = names
        byName[name, default: []].insert(ip)
    }

    public mutating func addReverse(name: String, ip: IPAddress) {
        if reverse.count >= maxIPs { reverse.removeAll() }
        reverse[ip] = name
    }

    private mutating func unlink(_ name: String, _ ip: IPAddress) {
        byName[name]?.remove(ip)
        if byName[name]?.isEmpty == true { byName[name] = nil }
    }

    /// Drops the oldest tenth, so eviction is rare.
    private mutating func evict() {
        let order = forward.map { ($0.key, $0.value.values.map(\.last).max() ?? 0) }.sorted { $0.1 < $1.1 }
        for (ip, _) in order.prefix(max(1, maxIPs / 10)) {
            for n in (forward[ip] ?? [:]).keys { unlink(n, ip) }
            forward[ip] = nil
        }
    }

    /// All names seen on an address, newest first.
    public func names(for ip: IPAddress) -> [String] {
        (forward[ip] ?? [:]).sorted { ($0.value.last, $1.key) > ($1.value.last, $0.key) }.map(\.key)
    }

    public func addresses(for name: String) -> Set<IPAddress> { byName[name] ?? [] }

    /// The best name for a connection that began at `started`.
    /// 1. The name in that very connection's TLS hello.
    /// 2. The newest DNS name already known when it began, else the first one after.
    /// 3. Reverse DNS. 4. The owner. 5. Nothing.
    public func best(for ip: IPAddress, started: Double, tls: String?, owner: String?) -> ResolvedName {
        if let tls { return ResolvedName(name: tls, source: .tls) }
        if let names = forward[ip], !names.isEmpty {
            let before = names.filter { $0.value.first <= started + 3 }
            let pick = before.max { ($0.value.last, $1.key) < ($1.value.last, $0.key) }
                ?? names.min { ($0.value.first, $0.key) < ($1.value.first, $1.key) }
            if let pick { return ResolvedName(name: pick.key, source: .dns) }
        }
        if let r = reverse[ip] { return ResolvedName(name: r, source: .reverseDNS) }
        if let owner { return ResolvedName(name: owner, source: .owner) }
        return ResolvedName(name: ip.description, source: .none)
    }

    public func hasForwardName(_ ip: IPAddress) -> Bool { forward[ip] != nil }
}
