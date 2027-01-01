// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CSystem
import Foundation

/// What can be learned about LuLu without root and without changing anything.
public struct LuLuStatus: Equatable, Sendable {
    public var installed = false
    public var filterRunning = false
    public var turnedOff = false
    public var prefsReadable = false
    /// The block list LuLu uses now: a path or a web address. Empty when none.
    public var blockList = ""

    public init() {}

    public static let app = URL(fileURLWithPath: "/Applications/LuLu.app")
    static let support = URL(fileURLWithPath: "/Library/Objective-See/LuLu")

    public static func read() -> LuLuStatus {
        var s = LuLuStatus()
        s.installed = FileManager.default.fileExists(atPath: app.path)
        s.filterRunning = Processes.allPIDs().contains { Processes.path($0)?.hasSuffix("/com.objective-see.lulu.extension") == true }
        guard var prefs = plist(support.appendingPathComponent("preferences.plist")) else { return s }
        s.prefsReadable = true
        // LuLu keeps settings per profile.
        if let profile = prefs["currentProfile"] as? String, !profile.isEmpty {
            let path = profile.hasPrefix("/") ? URL(fileURLWithPath: profile) : support.appendingPathComponent("Profiles/\(profile)")
            guard let p = plist(path.appendingPathComponent("preferences.plist")) else { s.prefsReadable = false; return s }
            prefs = p
        }
        s.turnedOff = prefs["disabled"] as? Bool ?? false
        if prefs["useBlockList"] as? Bool ?? true { s.blockList = prefs["blockList"] as? String ?? "" }
        return s
    }

    private static func plist(_ url: URL) -> [String: Any]? {
        guard let d = try? Data(contentsOf: url) else { return nil }
        return try? PropertyListSerialization.propertyList(from: d, format: nil) as? [String: Any]
    }

    public func uses(_ file: URL) -> Bool {
        guard !blockList.isEmpty else { return false }
        let path = blockList.hasPrefix("file://") ? (URL(string: blockList)?.path ?? "") : (blockList as NSString).expandingTildeInPath
        return URL(fileURLWithPath: path).resolvingSymlinksInPath().path == file.resolvingSymlinksInPath().path
    }

    /// macOS keeps LuLu out of these folders, so a list there is silently ignored.
    public var listIsOutOfReach: Bool {
        let p = blockList.hasPrefix("file://") ? (URL(string: blockList)?.path ?? "") : (blockList as NSString).expandingTildeInPath
        let parts = p.split(separator: "/")
        return parts.count > 3 && parts[0] == "Users" && ["Desktop", "Documents", "Downloads"].contains(String(parts[2]))
    }
    public var hasOtherList: Bool { !blockList.isEmpty }

    public func engineStatus(for file: URL) -> EngineStatus {
        if !installed { return .waiting("LuLu is not installed.") }
        if !filterRunning { return .waiting("LuLu's filter is not running.") }
        if !prefsReadable { return .waiting("LuLu's settings can't be read, so Wherebound can't confirm the setup.") }
        if listIsOutOfReach { return .waiting("LuLu is set to a list on the Desktop or in Documents or Downloads. macOS does not let LuLu read files there, so nothing in it is blocked.") }
        if !uses(file) { return .waiting(hasOtherList ? "LuLu is using a different block list." : "LuLu is not using Wherebound's list yet.") }
        if turnedOff { return .waiting("LuLu is turned off.") }
        return .active
    }
}
