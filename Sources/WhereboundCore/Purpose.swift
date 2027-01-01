// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

public enum Purpose: String, Codable, CaseIterable, Identifiable, Sendable {
    case web, update, sync, messaging, email, telemetry, ads, ai, developer, remote, vpn, media, lookup, local, upload, unknown
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .web: "Web browsing"
        case .update: "Software update"
        case .sync: "Sync or backup"
        case .messaging: "Messaging or push"
        case .email: "Email"
        case .telemetry: "Telemetry or analytics"
        case .ads: "Ads or tracking"
        case .ai: "AI service"
        case .developer: "Developer tool"
        case .remote: "Remote access"
        case .vpn: "VPN"
        case .media: "Media"
        case .lookup: "Name lookup"
        case .local: "Local network"
        case .upload: "Large upload"
        case .unknown: "Unknown"
        }
    }
}

public enum Confidence: Int, Comparable, Sendable {
    case none, low, medium, high
    public static func < (a: Confidence, b: Confidence) -> Bool { a.rawValue < b.rawValue }
    public var title: String { ["", "low", "medium", "high"][rawValue] }
}

public struct Assessment: Equatable, Sendable {
    public var purpose: Purpose = .unknown
    public var confidence: Confidence = .none
    public var reasons: [String] = []
    public var alsoPossible: Purpose?
    /// Concrete oddities. They matter only together; see `worthALook`.
    public var concerns: [String] = []
    public var worthALook = false
    public init(purpose: Purpose = .unknown, confidence: Confidence = .none, reasons: [String] = [], alsoPossible: Purpose? = nil, concerns: [String] = [], worthALook: Bool = false) {
        self.purpose = purpose; self.confidence = confidence; self.reasons = reasons; self.alsoPossible = alsoPossible; self.concerns = concerns; self.worthALook = worthALook
    }
}

/// Everything the rules may look at, already cleaned and masked.
public struct Facts: Equatable, Sendable {
    public var app = ""
    public var program = ""
    public var script: String?
    public var commandWords: Set<String> = []
    public var programPath: String?
    public var isInterpreter = false
    public var signing: Signing?
    public var signerChange: String?
    public var destination = ""
    public var nameSource = NameSource.none
    public var ip: IPAddress
    public var port: UInt16
    public var proto = Proto.tcp
    public var wire: Wire?
    public var tls: HelloInfo?
    public var http: HTTPInfo?
    public var clearLogin = false
    /// Megabytes sent, in coarse steps, when it is a lot and far more than was received.
    public var bigUploadMB: Int?
    public var checkInSeconds: Int?
    /// The connection began while names were being read, and still none was seen.
    public var nameMissing = false
    public init(ip: IPAddress, port: UInt16) { self.ip = ip; self.port = port }

    public static func bigUpload(sent: UInt64?, received: UInt64?) -> Int? {
        guard let sent, let received, sent >= 50_000_000, sent / 4 >= received else { return nil }
        let mb = Int(clamping: sent / 1_000_000)
        return mb < 1000 ? mb / 50 * 50 : mb / 500 * 500
    }
}

/// Fixed rules, no AI. The same facts always give the same answer.
public struct PurposeEngine: Sendable {
    struct Rule: Codable, Sendable {
        var purpose: Purpose
        var general: Bool?
        var points: Int
        var why: String
        var domains: [String]?, apps: [String]?, programs: [String]?, words: [String]?, ports: [UInt16]?, wire: [Wire]?, alpn: [String]?
        var udp: Bool?
    }
    private struct File: Codable { var rules: [Rule] }
    private struct Compiled: Sendable { let rule: Rule; let domains, apps, programs, words, alpn: Set<String>; let ports: Set<UInt16> }
    private let rules: [Compiled]
    public static let standard = try! PurposeEngine(json: Data(PackageResources.purpose_rules_json)) // covered by a test

    init(json: Data) throws {
        rules = try JSONDecoder().decode(File.self, from: json).rules.map { r in
            func set(_ a: [String]?) -> Set<String> { Set((a ?? []).map { $0.lowercased() }) }
            return Compiled(rule: r, domains: set(r.domains), apps: set(r.apps), programs: set(r.programs), words: set(r.words), alpn: set(r.alpn), ports: Set(r.ports ?? []))
        }
    }

    private var browsers: Set<String> { rules.first { $0.rule.purpose == .web }?.apps ?? [] }
    public func isBrowser(_ app: String) -> Bool { browsers.contains(app.lowercased()) }

    public func assess(_ f: Facts) -> Assessment {
        var specific: [Purpose: (points: Int, why: [String])] = [:], general = specific
        func add(_ p: Purpose, _ n: Int, _ why: String, general g: Bool = false) {
            if g { general[p, default: (0, [])].points += n; general[p]!.why.append(why) }
            else { specific[p, default: (0, [])].points += n; specific[p]!.why.append(why) }
        }

        // Where it goes.
        let tailnet = Self.isTailnet(f.ip), onLAN = !f.ip.isPublic && !tailnet
        if tailnet { add(.vpn, 5, "The address is inside a Tailscale network", general: true) }
        else if onLAN { add(.local, 5, "The address is on the local network or this Mac", general: true) }

        var suffixes = Set<String>()
        if f.nameSource >= .reverseDNS {
            let parts = f.destination.split(separator: ".")
            for i in parts.indices { suffixes.insert(parts[i...].joined(separator: ".")) }
        }
        let app = f.app.lowercased(), program = f.program.lowercased(), alpn = Set(f.tls?.alpn ?? [])
        for c in rules {
            var points = c.rule.points, why = c.rule.why
            if !c.domains.isEmpty {
                guard !c.domains.isDisjoint(with: suffixes) else { continue }
                if f.nameSource == .reverseDNS { points = min(points, 2); why += " (from reverse DNS, less certain)" }
                why += ": \(f.destination)"
            }
            if !c.apps.isEmpty { guard c.apps.contains(app) else { continue } }
            if !c.programs.isEmpty { guard c.programs.contains(program) else { continue } }
            if !c.words.isEmpty { guard !c.words.isDisjoint(with: f.commandWords) else { continue } }
            if !c.ports.isEmpty { guard c.ports.contains(f.port) else { continue } }
            if let w = c.rule.wire { guard let fw = f.wire, w.contains(fw) else { continue } }
            if !c.alpn.isEmpty { guard !c.alpn.isDisjoint(with: alpn) else { continue } }
            if c.rule.udp == true, f.proto != .udp { continue }
            add(c.rule.purpose, points, why, general: c.rule.general == true)
        }
        if let mb = f.bigUploadMB, specific.values.allSatisfy({ $0.points < 3 }), !onLAN, !tailnet { add(.upload, 3, "Sent over \(mb) MB, far more than it received") }

        var out = Self.choose(specific) ?? Self.choose(general) ?? Assessment()
        if out.purpose == .unknown, let hint = specific.values.flatMap(\.why).first { out.reasons = ["Too little to go on: " + hint.prefix(1).lowercased() + hint.dropFirst()] }
        if out.purpose != .unknown, let mb = f.bigUploadMB, out.purpose != .upload { out.reasons.append("Sent over \(mb) MB, far more than it received") }
        if let s = f.checkInSeconds { out.reasons.append("Active about every \(Self.duration(s))") }
        concerns(f, tailnet: tailnet, onLAN: onLAN, &out)
        if out.concerns.contains(where: { $0.hasPrefix("It contacts this address") }) { out.reasons.removeAll { $0.hasPrefix("Active about") } }
        return out
    }

    /// Best score wins. A close second lowers the confidence and is named.
    private static func choose(_ scores: [Purpose: (points: Int, why: [String])]) -> Assessment? {
        let order = scores.sorted { ($0.value.points, $1.key.rawValue) > ($1.value.points, $0.key.rawValue) }
        guard let best = order.first, best.value.points >= 2 else { return nil }
        var level: Confidence = best.value.points >= 5 ? .high : best.value.points >= 3 ? .medium : .low
        var also: Purpose?
        if order.count > 1, order[1].value.points >= 2 {
            also = order[1].key
            if best.value.points - order[1].value.points <= 1 { level = Confidence(rawValue: level.rawValue - 1)! }
        }
        // Two weak, equal hints are no answer.
        guard level > .none else { return nil }
        return Assessment(purpose: best.key, confidence: level, reasons: best.value.why, alsoPossible: also)
    }

    /// Needs two separate oddities, or a login sent in the clear over the internet.
    private func concerns(_ f: Facts, tailnet: Bool, onLAN: Bool, _ out: inout Assessment) {
        var weight = 0
        func note(_ n: Int, _ s: String) { weight += n; out.concerns.append(s) }
        let vouched = f.signing?.vouched ?? true // not known yet: say nothing
        let temp = ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/private/var/folders/", "/var/folders/", "/Users/Shared/"]
        let inside = !f.ip.isPublic
        if f.http?.sendsLogin == true || f.clearLogin {
            if inside { out.reasons.append("A login appears to be sent unencrypted, inside your own network") }
            else { note(2, "A login appears to be sent unencrypted, so others on the way could read it") }
        }
        if let c = f.signerChange { note(2, "The program is signed by someone else than before. \(c)") }
        // Inside the home or Tailscale network the rest is ordinary.
        if !inside {
            let explained = out.confidence >= .medium && out.purpose != .upload
            if let p = f.programPath, temp.contains(where: p.hasPrefix), !vouched { note(2, "The program runs from a temporary folder and no known developer signed it") }
            else if let s = f.script, temp.contains(where: s.hasPrefix) { note(1, "The script runs from a temporary folder") }
            if let s = f.checkInSeconds, f.nameMissing, !explained {
                note(1, "It contacts this address about every \(Self.duration(s))")
                if !vouched || f.isInterpreter { note(1, "The program never named or looked up this address where Wherebound could see it, and no known developer signed it") }
            }
            if let mb = f.bigUploadMB, !explained, !vouched || f.isInterpreter {
                note(2, "\(f.isInterpreter ? "A script" : "A program no known developer signed") sent over \(mb) MB, far more than it received, to a place not recognised as storage")
            }
            if f.wire == .ssh, [53, 80, 443].contains(f.port) { note(1, "It speaks SSH on port \(f.port), which is normally used for something else") }
        }
        out.worthALook = weight >= 2
    }

    static func isTailnet(_ ip: IPAddress) -> Bool { ip.inPrefix(IPAddress("100.64.0.0")!, 10) || ip.inPrefix(IPAddress("fd7a:115c:a1e0::")!, 48) }
    static func duration(_ s: Int) -> String { s < 120 ? "\(s) seconds" : "\(Int((Double(s) / 60).rounded())) minutes" }
}
