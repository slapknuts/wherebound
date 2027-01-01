// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Foundation
import Security

public enum Signing: Equatable, Sendable {
    case apple
    case developer(String)
    /// Built locally or by a package manager: nobody vouches for it.
    case adhoc
    case unsigned
    public var text: String {
        switch self {
        case .apple: "Apple"
        case .developer(let n): n
        case .adhoc: "No developer name (signed on a computer, not by a known developer)"
        case .unsigned: "Not signed"
        }
    }
    public var vouched: Bool { switch self { case .apple, .developer: true; default: false } }

    /// Checks the signature itself, not every file in the app, so it stays quick.
    static func read(_ path: String) -> Signing? { Signature.read(path)?.signing }
}

/// Who signed a program, and whether Apple checked it.
public struct Signature: Equatable, Sendable {
    public let signing: Signing
    /// Stays the same across updates by the same developer.
    public let signer: String
    /// True when a notarization ticket is on this Mac. Apple is not asked, so false means "not confirmed".
    public let notarized: Bool

    static func read(_ path: String) -> Signature? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return nil }
        let quick = SecCSFlags(rawValue: kSecCSDoNotValidateExecutable | kSecCSDoNotValidateResources)
        var apple: SecRequirement?, dev: SecRequirement?
        SecRequirementCreateWithString("anchor apple" as CFString, [], &apple)
        SecRequirementCreateWithString("anchor apple generic" as CFString, [], &dev)
        let plain = SecStaticCodeCheckValidity(code, quick, nil)
        if plain == errSecCSUnsigned { return Signature(signing: .unsigned, signer: "unsigned", notarized: false) }
        guard plain == errSecSuccess else { return nil }
        if SecStaticCodeCheckValidity(code, quick, apple) == errSecSuccess { return Signature(signing: .apple, signer: "apple", notarized: false) }
        guard SecStaticCodeCheckValidity(code, quick, dev) == errSecSuccess else { return Signature(signing: .adhoc, signer: "adhoc", notarized: false) }
        var info: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        let d = info as? [String: Any]
        let cert = (d?[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first
        let name = cert.flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? (d?[kSecCodeInfoTeamIdentifier as String] as? String) ?? "a registered developer"
        let text = Untrusted.clean(name.replacingOccurrences(of: "Developer ID Application: ", with: ""), limit: 100)
        let team = d?[kSecCodeInfoTeamIdentifier as String] as? String
        return Signature(signing: .developer(text), signer: "team:" + (team ?? text), notarized: notarized(path))
    }

    private static func notarized(_ path: String) -> Bool {
        var code: SecStaticCode?, rule: SecRequirement?
        // The ticket belongs to the app, not to a program inside it.
        let whole = Processes.enclosingBundle(path) ?? path
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: whole) as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString("notarized" as CFString, [], &rule) == errSecSuccess else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateExecutable | kSecCSDoNotValidateResources | (1 << 29)), rule) == errSecSuccess
    }
}

/// Remembers who signed each program, to notice when that changes. Paths are kept only as hashes.
public final class SignerLedger: @unchecked Sendable {
    struct Entry: Codable, Equatable { var app: String; var signer: String; var text: String; var new: String?; var newText: String? }
    private let lock = NSLock()
    private var entries: [String: Entry]
    private let file: URL

    public init(file: URL) {
        self.file = file
        entries = (try? JSONDecoder().decode([String: Entry].self, from: Data(contentsOf: file))) ?? [:]
    }

    /// Versions of an app share a key even when the program inside moved.
    static func key(_ path: String) -> String {
        let place = Processes.enclosingBundle(path).map { $0 + "|" + (path as NSString).lastPathComponent } ?? path
        return SHA256.hash(data: Data(place.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Returns what changed, in words, until the user accepts it. The same signer again is no change.
    func check(_ path: String, app: String, _ s: Signature) -> String? {
        lock.withLock {
            let k = Self.key(path)
            guard var e = entries[k] else {
                if entries.count < 5000 { entries[k] = Entry(app: app, signer: s.signer, text: s.signing.text); save() }
                return nil
            }
            if e.signer == s.signer {
                if e.new != nil { e.new = nil; e.newText = nil; entries[k] = e; save() }
                return nil
            }
            // Going from nobody to a known developer is a step up, not a warning.
            if !["apple"].contains(e.signer), !e.signer.hasPrefix("team:"), s.signing.vouched { entries[k] = Entry(app: app, signer: s.signer, text: s.signing.text); save(); return nil }
            if e.new != s.signer { e.new = s.signer; e.newText = s.signing.text; entries[k] = e; save() }
            return "It used to be signed by \(e.text). Now: \(s.signing.text)"
        }
    }

    public func accept(_ path: String) {
        lock.withLock {
            let k = Self.key(path)
            guard let e = entries[k], let n = e.new else { return }
            entries[k] = Entry(app: e.app, signer: n, text: e.newText ?? "")
            save()
        }
    }

    private func save() {
        guard let d = try? JSONEncoder().encode(entries) else { return }
        try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? d.write(to: file, options: .atomic)
        chmod(file.path, 0o600)
    }
}
