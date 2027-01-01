// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Foundation

/// Optional: reports "worth a look" items to an Aegida console as one of its agents.
/// It only ever sends. It never asks the console for commands, so the console can't make Wherebound do anything.
public final class AegidaLink: Sendable {
    public enum Failure: Error, Equatable, LocalizedError {
        case badAddress, unreachable, certificate(String), badCode, signedOut, refused(Int)
        public var errorDescription: String? {
            switch self {
            case .badAddress: "Enter the console's https address and port."
            case .unreachable: "The Aegida console did not answer."
            case .certificate: "The console uses its own certificate. Compare its fingerprint before you trust it."
            case .badCode: "The console did not accept the code. Codes work once and expire; create a new one."
            case .signedOut: "The console no longer accepts Wherebound. Connect it again with a new code."
            case .refused(let c): "The console refused the report (code \(c))."
            }
        }
    }
    public struct Settings: Codable, Equatable, Sendable {
        public var address: String
        public var fingerprint: String?
        /// How this Wherebound appears in the console. The Mac's own name is not sent.
        public var name: String
        public init(address: String, fingerprint: String? = nil, name: String = "Wherebound") { self.address = address; self.fingerprint = fingerprint; self.name = name }
    }
    private let http: LocalHTTP, name: String

    public convenience init(_ s: Settings) throws { try self.init(s, configuration: .ephemeral) }
    init(_ s: Settings, configuration: URLSessionConfiguration) throws {
        guard let u = LocalHTTP.base(s.address), u.scheme == "https", let url = u.url else { throw Failure.badAddress }
        http = LocalHTTP(url, trusted: s.fingerprint, configuration: configuration)
        name = s.name
    }
    public func close() { http.close() }

    private func post(_ path: String, token: String? = nil, _ body: [String: Any]) async throws -> (Int, [String: Any]) {
        do { return try await http.call("POST", path, headers: token.map { ["Authorization": "Bearer " + $0] } ?? [:], body: body) } catch let f as LocalHTTP.Failure {
            if case .certificate(let p) = f { throw Failure.certificate(p) }
            throw Failure.unreachable
        }
    }

    /// Trades a one-time code for a token. The command signing key that comes along is dropped.
    public func enroll(code: String) async throws -> String {
        let (c, o) = try await post("/api/agent/enroll", ["code": code.trimmingCharacters(in: .whitespacesAndNewlines), "hostname": String(name.prefix(100)), "os": "Darwin", "version": "wherebound"])
        guard c == 200, let t = o["token"] as? String, !t.isEmpty else { throw c == 403 ? Failure.badCode : .refused(c) }
        return t
    }

    public func send(_ visits: [Visit], token: String) async throws {
        let (c, _) = try await post("/api/agent/report", token: token, Self.report(visits))
        guard c == 200 else { throw c == 401 ? Failure.signedOut : .refused(c) }
    }

    /// The same fields as saved history and nothing more.
    static func report(_ visits: [Visit]) -> [String: Any] {
        // No scanned categories: the console then never closes an item just because this report lacks it.
        ["meta": ["categories": [String](), "source": "wherebound"] as [String: Any], "findings": visits.prefix(500).map { v -> [String: Any] in
            let key = [v.who, v.destination, String(v.port), v.proto].joined(separator: "|")
            return ["id": SHA256.hash(data: Data(("outbound|" + key).utf8)).prefix(8).map { String(format: "%02x", $0) }.joined(),
                    "category": "outbound", "key": key, "title": "\(v.who) contacted \(v.destination): worth a look", "severity": "low", "confidence": "heuristic",
                    "evidence": ["app": v.app, "script": v.script, "destination": v.destination, "owner": v.owner, "port": v.port, "protocol": v.proto, "likely_purpose": v.purpose.rawValue,
                                 "connections": v.connections, "bytes_received": v.received, "bytes_sent": v.sent, "first_seen": Int(v.first), "last_seen": Int(v.last)] as [String: Any],
                    "mitre": [String]()]
        }]
    }

    /// Exactly what would be sent, for the user to read first.
    public static func preview(_ visits: [Visit]) -> String {
        String(decoding: (try? JSONSerialization.data(withJSONObject: report(visits), options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])) ?? Data(), as: UTF8.self)
    }

    /// Made up, for when there is nothing to show yet.
    public static let example = Visit(hour: 0, app: "helper", destination: "host-40.example.net", site: "example.net", owner: "Sample Cloud Inc", port: 443, proto: "TCP", purpose: .unknown, first: 1_800_000_000, last: 1_800_003_600, connections: 12, received: 90_112, sent: 62_204, look: true)

    /// Items worth a look right now, as history would save them.
    public static func items(_ all: [Connection], now: Double) -> [Visit] {
        var out: [String: Visit] = [:]
        for c in all where c.assessment.worthALook && !c.isLocal {
            var v = Visit(c, now: now)
            v.hour = 0; v.first = c.firstSeen; v.last = c.lastSeen; v.connections = 1; v.received = Int64(clamping: c.bytesIn ?? 0); v.sent = Int64(clamping: c.bytesOut ?? 0)
            if out[v.id] == nil { out[v.id] = v } else { out[v.id]!.add(v) }
        }
        return out.values.sorted { $0.id < $1.id }
    }
}
