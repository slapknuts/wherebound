// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Foundation
import Security

/// JSON requests to one server the user typed in. No redirects, cookies or cache, and a
/// certificate macOS does not trust is accepted only when the user trusted its fingerprint.
final class LocalHTTP: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    enum Failure: Error, Equatable { case unreachable, certificate(String), badAnswer }
    private let base: URL, trusted: String?
    private let configuration: URLSessionConfiguration
    private lazy var session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    private let lock = NSLock()
    private var seenFingerprint: String?

    init(_ base: URL, trusted: String?, configuration c: URLSessionConfiguration = .ephemeral) {
        self.base = base; self.trusted = trusted
        c.httpCookieStorage = nil; c.urlCache = nil
        c.timeoutIntervalForRequest = 8; c.timeoutIntervalForResource = 20
        configuration = c
    }
    /// A session holds on to its delegate until it is told to finish.
    func close() { session.invalidateAndCancel() }

    /// Redirects could carry a password elsewhere, so none are followed.
    func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse, newRequest: URLRequest) async -> URLRequest? { nil }

    func urlSession(_ s: URLSession, task: URLSessionTask, didReceive c: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard c.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust, let trust = c.protectionSpace.serverTrust else { return (.performDefaultHandling, nil) }
        if SecTrustEvaluateWithError(trust, nil) { return (.performDefaultHandling, nil) }
        guard let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first else { return (.cancelAuthenticationChallenge, nil) }
        let print = SHA256.hash(data: SecCertificateCopyData(leaf) as Data).map { String(format: "%02X", $0) }.joined(separator: ":")
        if print == trusted { return (.useCredential, URLCredential(trust: trust)) }
        lock.withLock { seenFingerprint = print }
        return (.cancelAuthenticationChallenge, nil)
    }

    func call(_ method: String, _ path: String, headers: [String: String] = [:], body: Any? = nil) async throws -> (Int, [String: Any]) {
        var r = URLRequest(url: URL(string: base.absoluteString + path)!)
        r.httpMethod = method
        headers.forEach { r.setValue($1, forHTTPHeaderField: $0) }
        if let body { r.httpBody = try JSONSerialization.data(withJSONObject: body); r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        do {
            let (d, resp) = try await session.data(for: r)
            guard let code = (resp as? HTTPURLResponse)?.statusCode, d.count < 16 << 20 else { throw Failure.badAnswer }
            return (code, (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] ?? [:])
        } catch let f as Failure { throw f } catch {
            if let p = lock.withLock({ seenFingerprint }) { throw Failure.certificate(p) }
            throw Failure.unreachable
        }
    }

    /// Scheme, host and port only. Nil for anything else.
    static func base(_ address: String, paths: Set<String> = ["", "/"]) -> URLComponents? {
        var text = address.trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.contains("://") { text = "https://" + text }
        guard let u = URLComponents(string: text), let scheme = u.scheme?.lowercased(), ["http", "https"].contains(scheme), let host = u.host, !host.isEmpty,
              u.user == nil, u.password == nil, u.query == nil, u.fragment == nil, paths.contains(u.path) else { return nil }
        var out = URLComponents()
        out.scheme = scheme; out.host = host; out.port = u.port
        return out
    }
}
