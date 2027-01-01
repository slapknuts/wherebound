// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import Security

/// Talks to one Pi-hole (version 6) through its documented API.
/// https://docs.pi-hole.net/api/
public final class PiHoleClient: Sendable {
    public enum Failure: Error, Equatable, LocalizedError {
        case badAddress, needsHTTPS, unreachable, notPiHole, wrongPassword, needsAppPassword, busy, certificate(String), refused(String)
        public var errorDescription: String? {
            switch self {
            case .badAddress: "Enter the Pi-hole's address, such as https://pi.hole."
            case .needsHTTPS: "Without HTTPS the password can be read by others on the network. Wherebound allows that only inside your own network, and only if you agree."
            case .unreachable: "The Pi-hole did not answer."
            case .notPiHole: "Something answered there, but it does not look like Pi-hole version 6."
            case .wrongPassword: "The Pi-hole did not accept the password."
            case .needsAppPassword: "This Pi-hole uses two-factor sign-in. Create an app password in its web settings and use that."
            case .busy: "The Pi-hole says there were too many attempts. Try again later."
            case .certificate: "The Pi-hole uses its own certificate. Compare its fingerprint before you trust it."
            case .refused(let m): "The Pi-hole refused the change: \(m)"
            }
        }
    }
    public struct Settings: Codable, Equatable, Sendable {
        public var address: String
        public var allowHTTP = false
        /// SHA-256 of the certificate the user trusted, when it is not one macOS trusts.
        public var fingerprint: String?
        /// Tells this Mac's entries from those of another Mac that uses the same Pi-hole.
        public var mac: String
        public init(address: String, allowHTTP: Bool = false, fingerprint: String? = nil, mac: String = String(UUID().uuidString.prefix(8))) { self.mac = mac; self.address = address; self.allowHTTP = allowHTTP; self.fingerprint = fingerprint }
    }

    /// Marks our entries, so nobody else's are ever touched.
    private var tag: String { "Added by Wherebound (\(settings.mac))" }
    /// Entries made under the earlier name are ours too.
    private var tags: Set<String> { [tag, "Added by \(Earlier.name) (\(settings.mac))"] }
    private static let list = "/api/domains/deny/exact"
    private let settings: Settings, http: LocalHTTP

    public convenience init(_ s: Settings) throws { try self.init(s, configuration: .ephemeral) }
    init(_ s: Settings, configuration c: URLSessionConfiguration) throws {
        settings = s
        http = LocalHTTP(try Self.base(s), trusted: s.fingerprint, configuration: c)
    }
    public func close() { http.close() }

    static func base(_ s: Settings) throws -> URL {
        guard let u = LocalHTTP.base(s.address, paths: ["", "/", "/admin", "/admin/"]), let host = u.host, let url = u.url else { throw Failure.badAddress }
        if u.scheme == "http" {
            let ip = IPAddress(host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")))
            let near = ip.map { !$0.isPublic } ?? (host == "pi.hole" || host.hasSuffix(".local") || host.hasSuffix(".lan") || !host.contains("."))
            guard s.allowHTTP, near else { throw Failure.needsHTTPS }
        }
        return url
    }

    private func call(_ method: String, _ path: String, sid: String? = nil, body: [String: Any]? = nil) async throws -> (Int, [String: Any]) {
        do { return try await http.call(method, path, headers: sid.map { ["X-FTL-SID": $0] } ?? [:], body: body) } catch let f as LocalHTTP.Failure {
            switch f {
            case .unreachable: throw Failure.unreachable
            case .certificate(let p): throw Failure.certificate(p)
            case .badAnswer: throw Failure.notPiHole
            }
        }
    }

    /// Asks only whether a sign-in is needed. Sends no password.
    public func looksLikePiHole() async throws -> Bool {
        let (code, o) = try await call("GET", "/api/auth")
        let s = o["session"] as? [String: Any]
        return [200, 401].contains(code) && s?["valid"] is Bool && s?["totp"] is Bool
    }

    private func signedIn<T>(_ password: String, _ work: (String) async throws -> T) async throws -> T {
        guard try await looksLikePiHole() else { throw Failure.notPiHole }
        let (code, o) = try await call("POST", "/api/auth", body: ["password": password])
        let s = o["session"] as? [String: Any]
        guard code != 429 else { throw Failure.busy }
        guard code == 200, s?["valid"] as? Bool == true else { throw s?["totp"] as? Bool == true ? Failure.needsAppPassword : Failure.wrongPassword }
        // A Pi-hole without a password gives no session ID.
        let sid = s?["sid"] as? String ?? ""
        do {
            let v = try await work(sid)
            _ = try? await call("DELETE", "/api/auth", sid: sid)
            return v
        } catch {
            _ = try? await call("DELETE", "/api/auth", sid: sid)
            throw error
        }
    }

    public func check(password: String) async throws { try await signedIn(password) { _ in } }

    /// Makes our tagged entries match `names`. Returns names already blocked by someone else's entry.
    @discardableResult
    public func sync(names: [String], password: String) async throws -> [String] {
        try await signedIn(password) { sid in
            let (code, o) = try await call("GET", Self.list, sid: sid)
            guard code == 200, let items = o["domains"] as? [[String: Any]] else { throw Failure.refused("the list could not be read") }
            let plan = Self.plan(want: names, have: items, tags: tags)
            for name in plan.remove {
                guard let safe = name.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._"))) else { continue }
                let (c, e) = try await call("DELETE", Self.list + "/" + safe, sid: sid)
                guard [204, 404].contains(c) else { throw Failure.refused(Self.why(e, c)) }
            }
            for name in plan.add {
                let (c, e) = try await call("POST", Self.list, sid: sid, body: ["domain": name, "comment": tag, "groups": [0], "enabled": true])
                guard c == 201, ((e["processed"] as? [String: Any])?["errors"] as? [Any] ?? []).isEmpty else { throw Failure.refused(Self.why(e, c)) }
            }
            return plan.others
        }
    }

    static func plan(want: [String], have: [[String: Any]], tags: Set<String>) -> (add: [String], remove: [String], others: [String]) {
        var ours = Set<String>(), others = Set<String>()
        for i in have {
            guard let d = (i["domain"] as? String)?.lowercased() else { continue }
            if let c = i["comment"] as? String, tags.contains(c) { ours.insert(d) } else { others.insert(d) }
        }
        let w = Set(want)
        return (w.subtracting(ours).subtracting(others).sorted(), ours.subtracting(w).sorted(), w.intersection(others).sorted())
    }

    private static func why(_ o: [String: Any], _ code: Int) -> String {
        Untrusted.clean(((o["error"] as? [String: Any])?["message"] as? String) ?? "code \(code)", limit: 200)
    }
}

/// Blocks names, for every device that uses the Pi-hole. It can't block addresses.
public final class PiHoleBlocker: Blocker, @unchecked Sendable {
    private let settings: PiHoleClient.Settings
    private let password: () -> String?
    private let make: (PiHoleClient.Settings) throws -> PiHoleClient
    private let lock = NSLock()
    private var wanted: [String] = [], round = 0, state = EngineStatus.waiting("Connecting to the Pi-hole…")
    private var work: Task<Void, Never>?
    private var unreachable = false

    public convenience init(_ s: PiHoleClient.Settings, password: @escaping () -> String?) { self.init(s, password: password, make: { try PiHoleClient($0) }) }
    init(_ s: PiHoleClient.Settings, password: @escaping () -> String?, make: @escaping (PiHoleClient.Settings) throws -> PiHoleClient) {
        settings = s; self.password = password; self.make = make
    }

    public func status() -> EngineStatus { lock.withLock { state } }
    public func refusal(_ target: BlockTarget) -> String? {
        if case .ip = target { return "Pi-hole blocks names, not addresses, and no name is known for this connection." }
        return nil
    }

    public func deliver(_ entries: [BlockEntry], imported: [String]) {
        let names = (entries.map(\.target.description) + imported).compactMap(ListEngine.line).filter { IPAddress($0) == nil }
        lock.withLock { wanted = Array(Set(names)).sorted() }
        retry()
    }

    /// Only when it was away: trying a wrong password again and again would lock the account.
    public func retryIfUnreachable() { if lock.withLock({ unreachable && work == nil }) { retry() } }

    /// Sends the current list. Changes made meanwhile are sent right after.
    public func retry() {
        lock.withLock {
            round += 1
            state = .waiting("Updating the Pi-hole…")
            guard work == nil else { return }
            work = Task { [weak self] in await self?.run() }
        }
    }

    private func run() async {
        while true {
            let (names, mine) = lock.withLock { (wanted, round) }
            var result = EngineStatus.active
            do {
                guard let p = password() else { throw PiHoleClient.Failure.wrongPassword }
                let c = try make(settings)
                defer { c.close() }
                try await c.sync(names: names, password: p)
                lock.withLock { unreachable = false }
            } catch {
                lock.withLock { unreachable = (error as? PiHoleClient.Failure) == .unreachable }
                result = .waiting(error.localizedDescription)
            }
            let done = lock.withLock { () -> Bool in
                guard round == mine else { return false }
                state = result; work = nil
                return true
            }
            if done { return }
        }
    }
    /// For tests and for switching away: waits until the list was sent.
    public func settle() async { while let w = lock.withLock({ work }) { await w.value } }
}

/// The Pi-hole password, in the login keychain.
public enum Keychain {
    private static func query(_ name: String, _ service: String) -> [String: Any] { [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: name] }
    /// Nil deletes it, including a copy saved under the earlier name.
    public static func set(_ value: String?, for name: String, service: String = "Wherebound", earlier: String = Earlier.name) throws {
        SecItemDelete(query(name, service) as CFDictionary)
        guard let value else { SecItemDelete(query(name, earlier) as CFDictionary); return }
        var q = query(name, service)
        q[kSecValueData as String] = Data(value.utf8)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let s = SecItemAdd(q as CFDictionary, nil)
        guard s == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(s)) }
    }
    /// Falls back to what the earlier name saved, and keeps a copy under the new one. macOS may ask about that once.
    public static func get(_ name: String, service: String = "Wherebound", earlier: String = Earlier.name) -> String? {
        if let v = read(name, service) { return v }
        guard let v = read(name, earlier) else { return nil }
        try? set(v, for: name, service: service, earlier: earlier)
        return v
    }
    private static func read(_ name: String, _ service: String) -> String? {
        var q = query(name, service), out: CFTypeRef?
        q[kSecReturnData as String] = true
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(decoding: d, as: UTF8.self)
    }
}
