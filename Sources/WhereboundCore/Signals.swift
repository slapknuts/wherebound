// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Foundation

/// What a TLS client says about itself before encryption starts.
public struct HelloInfo: Equatable, Sendable {
    public var name: String?
    public var alpn: [String] = []
    /// Highest version offered, such as "1.3".
    public var version: String?
    /// JA4 client fingerprint, after FoxIO's published method (JA4 itself is BSD 3-Clause).
    public var ja4: String?
    public init(name: String? = nil, alpn: [String] = [], version: String? = nil, ja4: String? = nil) {
        self.name = name; self.alpn = alpn; self.version = version; self.ja4 = ja4
    }
}

enum JA4 {
    static func isGrease(_ v: Int) -> Bool { v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff }
    private static func hex(_ v: Int) -> String { String(format: "%04x", v) }
    private static func hash(_ s: String) -> String { SHA256.hash(data: Data(s.utf8)).prefix(6).map { String(format: "%02x", $0) }.joined() }

    static func fingerprint(version: Int, hasName: Bool, ciphers: [Int], extensions: [Int], signatures: [Int], alpn: [UInt8]?) -> String {
        let c = ciphers.filter { !isGrease($0) }, e = extensions.filter { !isGrease($0) }, s = signatures.filter { !isGrease($0) }
        let v = [0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"][version] ?? "00"
        func char(_ b: UInt8, first: Bool) -> String {
            let plain = (48...57).contains(b) || (65...90).contains(b) || (97...122).contains(b)
            return plain ? String(UnicodeScalar(b)) : String(String(format: "%02x", b).dropFirst(first ? 0 : 1).prefix(1))
        }
        let a = alpn.flatMap { l in l.first.map { char($0, first: true) + char(l.last!, first: false) } } ?? "00"
        let head = "t\(v)\(hasName ? "d" : "i")" + String(format: "%02d%02d", min(c.count, 99), min(e.count, 99)) + a
        let cs = c.map(hex).sorted().joined(separator: ","), es = e.filter { $0 != 0 && $0 != 0x10 }.map(hex).sorted().joined(separator: ",")
        let sig = s.isEmpty ? "" : "_" + s.map(hex).joined(separator: ",")
        return "\(head)_\(cs.isEmpty ? "000000000000" : hash(cs))_\(es.isEmpty ? "000000000000" : hash(es + sig))"
    }
}

/// The parts of an unencrypted web request worth showing. Never holds a body or a query.
public struct HTTPInfo: Equatable, Sendable {
    public var method: String?
    public var host: String?
    public var path: String?
    public var agent: String?
    public var contentType: String?
    public var sendsLogin = false
    public init(method: String? = nil, host: String? = nil, path: String? = nil, agent: String? = nil, contentType: String? = nil, sendsLogin: Bool = false) {
        self.method = method; self.host = host; self.path = path; self.agent = agent; self.contentType = contentType; self.sendsLogin = sendsLogin
    }
}

public enum Wire: String, Sendable, Codable { case tls, http, ssh, dns, quic, mail }

public enum WireEvent: Equatable, Sendable {
    case request(HTTPInfo)
    case response(contentType: String?)
    case ssh, mail, quic
    /// A password command on an unencrypted mail or file connection. The value is never kept.
    case clearLogin
}

/// Recognises unencrypted protocols from the start of a packet. Input is hostile.
public enum WireParser {
    static let limit = 4096
    private static let methods = ["GET", "POST", "PUT", "HEAD", "DELETE", "PATCH", "OPTIONS", "CONNECT"]

    public static func parse(_ payload: ArraySlice<UInt8>) -> WireEvent? {
        let p = payload.prefix(limit)
        func starts(_ s: String) -> Bool { p.starts(with: s.utf8) }
        if starts("SSH-2.0-") || starts("SSH-1.") { return .ssh }
        if starts("HTTP/1.") { return .response(contentType: headers(p).lines.lazy.compactMap { value($0, "content-type") }.first.map(shortType)) }
        if let m = methods.first(where: { starts($0 + " ") }) { return request(p, method: m) }
        if starts("PASS ") || starts("AUTH PLAIN ") || starts("AUTH LOGIN") { return .clearLogin }
        if starts("EHLO ") || starts("HELO ") || starts("* OK") || starts("+OK ") { return .mail }
        if starts("220 "), String(decoding: p.prefix(200), as: UTF8.self).uppercased().contains("SMTP") { return .mail }
        return nil
    }

    /// QUIC long header with a real version number.
    public static func isQUIC(_ p: ArraySlice<UInt8>) -> Bool {
        guard p.count >= 7, let f = p.first, f & 0xc0 == 0xc0 else { return false }
        let v = p.dropFirst().prefix(4).reduce(0) { $0 << 8 | Int($1) }
        return v == 1 || v == 0x6b33_43cf || v >> 8 == 0xff0000
    }

    private static func headers(_ p: ArraySlice<UInt8>) -> (lines: [Substring], body: Substring) {
        // Latin-1 keeps one character per byte, so nothing can fail to decode.
        let text = String(String.UnicodeScalarView(p.map { UnicodeScalar($0) }))
        let end = text.range(of: "\r\n\r\n")
        return (text[..<(end?.lowerBound ?? text.endIndex)].split(separator: "\r\n").prefix(64).map { $0 }, end.map { text[$0.upperBound...] } ?? "")
    }
    private static func value(_ line: Substring, _ name: String) -> String? {
        guard let c = line.firstIndex(of: ":"), line[..<c].lowercased() == name else { return nil }
        return line[line.index(after: c)...].trimmingCharacters(in: .whitespaces)
    }
    private static func shortType(_ s: String) -> String { Untrusted.clean(String(s.prefix { $0 != ";" }), limit: 60) }

    private static let loginField = try! NSRegularExpression(pattern: "(?:^|[?&\"'\\s;])(?:password|passwd|pwd|passphrase)[\"']?\\s*[=:]\\s*[^&\\s]", options: .caseInsensitive)
    private static func hasLogin(_ s: some StringProtocol) -> Bool { let t = String(s); return loginField.firstMatch(in: t, range: NSRange(t.startIndex..., in: t)) != nil }

    private static func request(_ p: ArraySlice<UInt8>, method: String) -> WireEvent? {
        let (lines, body) = headers(p)
        let first = lines.first?.split(separator: " ") ?? []
        guard first.count >= 2, first.count < 3 || first[2].hasPrefix("HTTP/") else { return nil }
        let target = first[1]
        var info = HTTPInfo(method: method)
        var path = String(target.prefix { $0 != "?" && $0 != "#" })
        // A proxy request names the whole address, which could hold user:password@.
        if let scheme = path.range(of: "://") {
            let rest = path[scheme.upperBound...]
            if rest.prefix(while: { $0 != "/" }).contains("@") { info.sendsLogin = true }
            path = rest.firstIndex(of: "/").map { String(rest[$0...]) } ?? "/"
        }
        info.path = method == "CONNECT" ? nil : Untrusted.clean(path.split(separator: "/", omittingEmptySubsequences: false).map { Secrets.text(String($0)) }.joined(separator: "/"), limit: 200)
        if hasLogin(target) || hasLogin(body) { info.sendsLogin = true }
        for l in lines.dropFirst() {
            if let h = value(l, "host") { info.host = Hostname.clean(h.prefix { $0 != ":" }) ?? IPAddress(h.prefix { $0 != ":" })?.description }
            if let a = value(l, "user-agent") { info.agent = Untrusted.clean(Secrets.text(a), limit: 120) }
            if let t = value(l, "content-type") { info.contentType = shortType(t) }
            if let a = value(l, "authorization")?.lowercased(), a.hasPrefix("basic ") || a.hasPrefix("bearer ") || a.hasPrefix("digest ") { info.sendsLogin = true }
        }
        return .request(info)
    }
}

/// Finds evenly spaced activity. Nettop reports every two seconds, so times are that coarse.
public enum CheckIns {
    public static let needed = 7
    /// The usual gap in seconds when the last activity times are regular, else nil.
    public static func interval(_ times: [Double]) -> Double? {
        let t = Array(times.suffix(24))
        guard t.count >= needed else { return nil }
        let gaps = zip(t.dropFirst(), t).map { $0 - $1 }.sorted()
        let median = gaps[gaps.count / 2]
        guard median >= 10 else { return nil } // faster than this is simply a busy connection
        let allowed = max(2.5, median * 0.1)
        let off = gaps.filter { abs($0 - median) > allowed }.count
        return Double(off) <= Double(gaps.count) * 0.15 ? median : nil
    }
}
