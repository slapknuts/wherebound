// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// Test versions of this app had another name. Their blocks, history and settings carry over;
/// nothing of theirs is deleted.
public enum Earlier {
    public static let name = "Outbound"
    public static let bundleID = "local.outbound.app"
    static let keys = ["blocker", "pihole", "aegida", "aegidaOn", "historyOn", "historyDays", "alerts", "explainModel", "explainAllowed"]

    /// The earlier folder stays in use where it is, because LuLu is set to the list inside it.
    /// Another program could own a folder of that name, so only one with our own list counts.
    public static func dataFolder(in base: URL) -> URL {
        let new = base.appendingPathComponent("Wherebound"), old = base.appendingPathComponent(name)
        func used(_ u: URL, by who: String) -> Bool {
            let mine = ["blocks.json", "signers.json", "ip2asn-combined.tsv.gz"].contains { FileManager.default.fileExists(atPath: u.appendingPathComponent($0).path) }
            return mine || (try? String(contentsOf: u.appendingPathComponent("blocked.txt"), encoding: .utf8))?.hasPrefix("# Written by \(who).") == true
        }
        guard !used(new, by: "Wherebound"), used(old, by: name) else { return new }
        return old
    }

    /// Copies settings once. Returns whether anything was copied.
    @discardableResult
    public static func carryOver(from old: [String: Any]?, to new: UserDefaults) -> Bool {
        guard !new.bool(forKey: "carriedOver") else { return false }
        new.set(true, forKey: "carriedOver")
        var any = false
        for k in keys { if let v = old?[k], new.object(forKey: k) == nil { new.set(v, forKey: k); any = true } }
        return any
    }
}
