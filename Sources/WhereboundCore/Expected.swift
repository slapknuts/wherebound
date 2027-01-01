// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Foundation

/// App and destination pairs the user called expected. The program and script paths are
/// stored only as a hash; the app name and destination are kept readable for the list.
public struct ExpectedItem: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let app: String
    public let destination: String

    public init(_ c: Connection) {
        var what = c.process?.path ?? c.app.executablePath ?? c.app.name
        // For a script, the script counts, not the interpreter every script shares.
        switch c.process?.script {
        case .file(let f): what += "\n" + f
        case .module(let m): what += "\n-m " + m
        case .inline: what += "\n" + (c.process?.arguments ?? []).joined(separator: "\u{0}")
        case nil: break
        }
        let place = c.name.source >= .reverseDNS ? c.name.name : c.key.remote.ip.description
        id = SHA256.hash(data: Data("\(what)\n\(place)\n\(c.key.remote.port)".utf8)).map { String(format: "%02x", $0) }.joined()
        app = c.app.name
        destination = place
    }
}

public struct ExpectedStore {
    public private(set) var items: [ExpectedItem] = []
    private var ids: Set<String> = []
    private let file: URL
    public init(file: URL) {
        self.file = file
        items = (try? JSONDecoder().decode([ExpectedItem].self, from: Data(contentsOf: file))) ?? []
        ids = Set(items.map(\.id))
    }
    public func contains(_ c: Connection) -> Bool { !ids.isEmpty && ids.contains(ExpectedItem(c).id) }
    public mutating func add(_ c: Connection) throws { let i = ExpectedItem(c); if !ids.contains(i.id) { try save(items + [i]) } }
    public mutating func remove(_ id: String) throws { try save(items.filter { $0.id != id }) }
    private mutating func save(_ next: [ExpectedItem]) throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(next).write(to: file, options: .atomic)
        items = next
        ids = Set(next.map(\.id))
    }
}
