// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Darwin
import Foundation
import Security

public enum SharingKind: String, Codable, CaseIterable, Sendable {
    case ads, analytics
    public var title: String { self == .ads ? "Advertising" : "Analytics" }
}

/// What the user set for one website. Nil follows the privacy choice made on the site itself.
public struct SharingSite: Codable, Equatable, Sendable {
    public var allow: [SharingKind]?
    public init(allow: [SharingKind]? = nil) { self.allow = allow }
}

/// What the user lets one Mac app send. Apps keep no record of a privacy choice that others can read.
public struct SharingApp: Codable, Identifiable, Equatable, Sendable {
    public let name: String
    /// Everything that runs from inside this path counts as the app, helpers included.
    public let path: String
    public var allow: [SharingKind] = []
    /// Places the user decided one by one. They win over allow.
    public var places: [String: Bool] = [:]
    /// Decrypt what it sends to listed companies. Has no effect until a certificate is trusted on this Mac.
    public var inspect = false
    public var id: String { path }

    /// Nil if mitmproxy could not be told to capture exactly this app.
    public init?(_ app: AppIdentity) {
        guard let p = app.bundlePath.map({ $0.hasSuffix("/") ? $0 : $0 + "/" }) ?? app.executablePath,
              p.hasPrefix("/"), p.count > 3, !p.contains(where: { ",@\n".contains($0) }) else { return nil }
        name = app.name; path = p
    }
}

/// Saved, and read by the filter, as one file.
public struct SharingPolicy: Codable, Equatable, Sendable {
    /// Off means watch only: requests are judged and listed, and nothing is changed.
    public var block = false
    public var personal = true
    public var sites: [String: SharingSite] = [:]
    public var apps: [SharingApp] = []
    public var companies: [String: [String]] = Self.listed

    public init() {}
    /// Written by hand, like the purpose rules.
    public static let listed = try! JSONDecoder().decode([String: [String]].self, from: Data(PackageResources.sharing_companies_json)) // covered by a test

    /// Takes a name or a pasted address and gives the site to add.
    public static func site(_ typed: String) -> String? {
        var s = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        if let r = s.range(of: "://") { s = String(s[r.upperBound...]) }
        s = String(s.prefix { !"/?#:".contains($0) })
        guard let name = Hostname.blockable(s) else { return nil }
        let site = Site.of(name)
        // An ending such as co.uk is not a site: it would cover everyone under it.
        guard Site.of("x." + site) == site else { return nil }
        return site
    }

    public static func load(_ file: URL) -> SharingPolicy {
        var p = (try? JSONDecoder().decode(SharingPolicy.self, from: Data(contentsOf: file))) ?? SharingPolicy()
        p.companies = listed // the list belongs to this version of Wherebound
        return p
    }
    public func save(_ file: URL) throws {
        let e = JSONEncoder(); e.outputFormatting = [.sortedKeys, .prettyPrinted]
        try e.encode(self).write(to: file, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }
}

/// One line from the filter. It never holds web addresses or values.
public struct SharingEvent: Decodable, Equatable, Sendable {
    public enum What: String, Decodable, Sendable { case ready, choice, request, app, declined, unknown, problem }
    public enum Action: String, Decodable, Sendable { case blocked, over, allowed, cleaned, details, unread }
    public enum Why: String, Decodable, Sendable { case set, choice, google, none, rule, place, other }
    public var event: What
    public var site: String?, company: String?, kind: SharingKind?, why: Why?, action: Action?, details: Int?, time: Double?
    public var allowed: [SharingKind]?
    public var app: String?, host: String?
    public var port: Int?, key: String?, text: String?

    static func parse(_ line: some Sequence<UInt8>) -> SharingEvent? { try? JSONDecoder().decode(SharingEvent.self, from: Data(line)) }
}

/// Requests from one site, or one app, to one place that were treated alike.
public struct SharingRow: Identifiable, Equatable, Sendable {
    public let site: String, company: String, kind: SharingKind?, action: SharingEvent.Action, why: SharingEvent.Why
    public var count = 1, last: Double
    public var id: String { [site, company, kind?.rawValue ?? "", action.rawValue, why.rawValue].joined(separator: " ") }

    public init(site: String, company: String, kind: SharingKind?, action: SharingEvent.Action, why: SharingEvent.Why, count: Int = 1, last: Double) {
        self.site = site; self.company = company; self.kind = kind; self.action = action; self.why = why; self.count = count; self.last = last
    }
    public init?(_ e: SharingEvent) {
        if e.event == .app {
            guard let app = e.app, let h = e.host, let a = e.action, let w = e.why else { return nil }
            // One row for each site, which is also what the user can decide about.
            let place = Hostname.blockable(h).map { Site.of($0) } ?? Untrusted.clean(h)
            self.init(site: Untrusted.clean(app), company: place, kind: e.kind, action: a, why: w, last: e.time ?? 0)
            return
        }
        guard e.event == .request, let s = e.site, let c = e.company, let k = e.kind, let a = e.action, let w = e.why else { return nil }
        self.init(site: Untrusted.clean(s), company: Untrusted.clean(c), kind: k, action: a, why: w, last: e.time ?? 0)
    }

    public var result: String {
        switch action {
        case .blocked: "Blocked"
        case .over: "Sent, would be blocked"
        case .allowed: "Allowed"
        case .cleaned: "Allowed, personal details removed"
        case .details: "Sent, holds personal details"
        case .unread: "Allowed, contents could not be read"
        }
    }
    public var reason: String {
        switch why {
        case .set: "You set this for the site"
        case .choice: "The choice saved by the site"
        case .google: "What the site told Google about your choice"
        case .rule: "You set this for the app"
        case .place: "You set this for the destination"
        case .other: "Not a listed advertising or analytics company"
        case .none: "No choice seen yet, so nothing optional is allowed"
        }
    }
}

public struct SharingLog: Sendable {
    public private(set) var rows: [SharingRow] = []
    /// The choice each site saved.
    public private(set) var choices: [String: [SharingKind]] = [:]
    /// Requests to a listed company where the browser did not say which page sent them.
    public private(set) var unknown = 0
    /// Names where an app did not accept the certificate, so its connections there are left encrypted.
    public private(set) var declined: [String: Set<String>] = [:]
    public init(rows: [SharingRow] = [], choices: [String: [SharingKind]] = [:]) { self.rows = rows; self.choices = choices }

    public mutating func add(_ e: SharingEvent) {
        switch e.event {
        case .choice: if let s = e.site { choices[s] = e.allowed ?? [] }
        case .unknown: unknown += 1
        case .request, .app:
            guard let r = SharingRow(e) else { return }
            if let i = rows.firstIndex(where: { $0.id == r.id }) { rows[i].count += 1; rows[i].last = r.last }
            else if rows.count < 2000 { rows.append(r) }
        case .declined: if let a = e.app, let h = e.host { declined[a, default: []].insert(h) }
        case .ready, .problem: break
        }
    }
}

/// A browser that takes its proxy and trusted key from the command line, so nothing has to be
/// changed on the Mac: no system proxy, and no certificate in the keychain.
public struct SharingBrowser: Identifiable, Equatable, Sendable {
    public let name: String, app: URL
    public init(name: String, app: URL) { self.name = name; self.app = app }
    public var id: String { app.path }
    static let known = ["Google Chrome", "Brave Browser", "Microsoft Edge", "Vivaldi", "Chromium"]

    public static func find(exists: (String) -> Bool = FileManager.default.fileExists(atPath:)) -> [SharingBrowser] {
        known.compactMap { n in
            ["/Applications/", FileManager.default.homeDirectoryForCurrentUser.path + "/Applications/"].map { $0 + n + ".app" }.first(where: exists)
                .map { SharingBrowser(name: n, app: URL(fileURLWithPath: $0)) }
        }
    }
    /// Its own folder keeps it apart from the user's normal browser, which stays as it is.
    public func arguments(port: Int, key: String, folder: URL) -> [String] {
        ["--user-data-dir=\(folder.appendingPathComponent(name).path)", "--proxy-server=http://127.0.0.1:\(port)", "--ignore-certificate-errors-spki-list=\(key)",
         "--no-first-run", "--no-default-browser-check"]
    }
}

/// The certificate for looking inside app connections. mitmproxy makes one the first time it starts.
/// Wherebound only checks whether the user has trusted it, and has no code that trusts it for them.
public enum SharingCertificate {
    static let folder = "key-apps"
    public static func file(in sharing: URL) -> URL { sharing.appendingPathComponent("\(folder)/mitmproxy-ca-cert.cer") }

    public static func isTrusted(in sharing: URL) -> Bool {
        guard let text = try? String(contentsOf: file(in: sharing), encoding: .utf8),
              let der = Data(base64Encoded: text.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("-----") }.joined()),
              let certificate = SecCertificateCreateWithData(nil, der as CFData) else { return false }
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(certificate, SecPolicyCreateBasicX509(), &trust) == errSecSuccess, let trust else { return false }
        SecTrustSetNetworkFetchAllowed(trust, false)
        return SecTrustEvaluateWithError(trust, nil)
    }
}

/// Runs mitmproxy's mitmdump with Wherebound's filter, reachable only from this Mac.
public final class SharingProxy: @unchecked Sendable {
    public enum Failure: LocalizedError {
        case noApps
        public var errorDescription: String? { "Add an app first." }
    }
    public static let places = ["/opt/homebrew/bin/mitmdump", "/usr/local/bin/mitmdump", "/Applications/mitmproxy.app/Contents/MacOS/mitmdump"]
    public static func find() -> URL? { places.first(where: FileManager.default.isExecutableFile(atPath:)).map { URL(fileURLWithPath: $0) } }

    public enum Part: Sendable {
        case sites
        /// Captured with mitmproxy's own system extension, and never decrypted.
        case apps
    }
    private let folder: URL
    private let part: Part
    private let queue = DispatchQueue(label: "wherebound.sharing")
    private var process: Process?
    private var input: Pipe?
    private var partial = Data()
    private var lastWords = ""
    /// Both are called on a private queue. onEnd gets the last message if it ended by itself.
    public var onEvent: (@Sendable (SharingEvent) -> Void)?
    public var onEnd: (@Sendable (String?) -> Void)?

    /// folder holds the policy, the filter, and a key made on this Mac that only the separate browser trusts.
    public init(folder: URL, part: Part = .sites) { self.folder = folder; self.part = part }
    public var policyFile: URL { folder.appendingPathComponent("policy.json") }

    public static func prepare(_ folder: URL) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
    }

    public func start(_ program: URL, port: Int = 0, apps: [SharingApp] = []) throws {
        try queue.sync {
            guard process == nil else { return }
            try Self.prepare(folder)
            let script = folder.appendingPathComponent("sharing_filter.py")
            try Data(PackageResources.sharing_filter_py).write(to: script, options: .atomic)
            let p = Process(), input = Pipe(), output = Pipe()
            p.executableURL = program
            p.arguments = try Self.arguments(part, folder: folder, script: script, port: Self.isFree(port) ? port : 0, apps: apps)
            p.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin", "TMPDIR": NSTemporaryDirectory(), "WHEREBOUND_POLICY": policyFile.path,
                             "WHEREBOUND_CERT": part == .apps && SharingCertificate.isTrusted(in: folder) ? "1" : "0", "WHEREBOUND_PART": part == .apps ? "apps" : "sites", "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "en_US.UTF-8"]
            p.standardInput = input; p.standardOutput = output; p.standardError = output
            partial = Data(); lastWords = ""
            output.fileHandleForReading.readabilityHandler = { [weak self] h in
                let d = h.availableData
                if d.isEmpty { h.readabilityHandler = nil }
                self?.queue.async { self?.receive(d) }
            }
            p.terminationHandler = { [weak self] p in self?.queue.asyncAfter(deadline: .now() + 0.2) { self?.ended(p) } }
            try p.run()
            process = p; self.input = input
        }
    }

    static func arguments(_ part: Part, folder: URL, script: URL, port: Int, apps: [SharingApp]) throws -> [String] {
        let mode: [String]
        switch part {
        case .sites: mode = ["--mode", "regular", "--listen-host", "127.0.0.1", "--listen-port", String(port), "--set", "connection_strategy=lazy"]
        case .apps:
            // Without a name, mitmproxy would capture every app.
            guard !apps.isEmpty else { throw Failure.noApps }
            mode = ["--mode", "local:" + apps.map(\.path).joined(separator: ",")]
        }
        return ["-q"] + mode + ["--set", "confdir=\(folder.appendingPathComponent(part == .apps ? SharingCertificate.folder : "key").path)", "-s", script.path]
    }

    /// mitmproxy ends when its input closes, which also happens if Wherebound crashes.
    public func stop() {
        queue.sync {
            guard let p = process else { return }
            process = nil
            try? input?.fileHandleForWriting.close()
            input = nil
            DispatchQueue.global().asyncAfter(deadline: .now() + 3) { if p.isRunning { p.terminate() } }
        }
    }

    private func receive(_ d: Data) {
        partial += d
        while let nl = partial.firstIndex(of: 10) {
            let line = partial[partial.startIndex..<nl]
            if let e = SharingEvent.parse(line) { onEvent?(e) } else if !line.isEmpty { lastWords = String(Untrusted.clean(String(decoding: line, as: UTF8.self)).prefix(300)) }
            partial = Data(partial[(nl + 1)...])
        }
        if partial.count > 1 << 16 { partial = Data() }
    }

    private func ended(_ p: Process) {
        guard process === p else { return onEnd?(nil) ?? () }
        process = nil; input = nil
        onEnd?(lastWords.isEmpty ? "mitmproxy stopped." : "mitmproxy stopped: \(lastWords)")
    }

    /// The same port each time lets a browser window that is still open carry on.
    static func isFree(_ port: Int) -> Bool {
        guard (1024...65535).contains(port) else { return false }
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { return false }
        defer { close(s) }
        var yes: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET); a.sin_port = in_port_t(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 } }
    }
}
