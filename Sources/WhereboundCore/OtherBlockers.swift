// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// Shows connections and keeps the saved blocks, but enforces nothing.
public final class ViewOnly: Blocker {
    public init() {}
    public func deliver(_ entries: [BlockEntry], imported: [String]) {}
    public func status() -> EngineStatus { .waiting("Wherebound is set to view only, so nothing is blocked.") }
    public func refusal(_ target: BlockTarget) -> String? { "Wherebound is set to view only. Choose a blocker in Settings first." }
}

/// Little Snitch offers no supported way for another app to add a rule, so blocks are
/// kept here and can be exported in its published rule group format.
public final class LittleSnitchExport: Blocker {
    public init() {}
    public func deliver(_ entries: [BlockEntry], imported: [String]) {}
    public func status() -> EngineStatus { .waiting("Wherebound can't tell Little Snitch what to block. Export the list and add it there yourself.") }

    /// https://help.obdev.at/littlesnitch6/adv-lsrules-file-format
    public static func rules(_ entries: [BlockEntry], imported: [String]) throws -> Data {
        var hosts: [String] = [], addresses: [String] = []
        for raw in entries.map(\.target.description) + imported {
            guard let l = ListEngine.line(raw) else { continue }
            if IPAddress(l) == nil { if !hosts.contains(l) { hosts.append(l) } } else if !addresses.contains(l) { addresses.append(l) }
        }
        var top: [String: Any] = ["name": "Wherebound", "description": "Destinations blocked in Wherebound, for every app."]
        // A name is enough here: Little Snitch knows names, so other sites on the same address keep working.
        if !hosts.isEmpty { top["denied-remote-hosts"] = hosts }
        if !addresses.isEmpty { top["denied-remote-addresses"] = addresses }
        return try JSONSerialization.data(withJSONObject: top, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    }
}
