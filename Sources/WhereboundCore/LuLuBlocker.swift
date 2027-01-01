// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// LuLu reads a plain text list: one host or address per line.
public final class LuLuBlocker: Blocker {
    public let listFile: URL
    private let read: () -> EngineStatus

    public init(directory: URL, status: (() -> EngineStatus)? = nil) throws {
        let file = directory.appendingPathComponent("blocked.txt")
        listFile = file
        read = status ?? { LuLuStatus.read().engineStatus(for: file) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: file.path) { try deliver([], imported: []) }
    }

    public func status() -> EngineStatus { read() }

    public func deliver(_ entries: [BlockEntry], imported: [String]) throws {
        try Self.render(entries: entries, imported: imported).write(to: listFile, atomically: true, encoding: .utf8)
    }

    static func render(entries: [BlockEntry], imported: [String]) -> String {
        var out = ["# Written by Wherebound. Edit blocks in the app; changes made here are overwritten."], seen = Set<String>()
        func put(_ raw: String) { if let l = ListEngine.line(raw), seen.insert(l).inserted { out.append(l) } }
        for e in entries {
            put(e.target.description)
            e.addresses.forEach(put)
        }
        imported.forEach(put)
        return out.joined(separator: "\n") + "\n"
    }
}
