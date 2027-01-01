// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// Names come from packets and files, so they are untrusted until they pass here.
public enum Hostname {
    /// Lowercased name without a trailing dot, or nil if it is not a plain DNS name.
    /// Only a-z 0-9 - _ . pass, which also rules out line breaks that could
    /// smuggle extra lines into the block list, and look-alike characters in the UI.
    public static func clean(_ raw: some StringProtocol) -> String? {
        var s = raw.lowercased()
        if s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.utf8.count <= 253 else { return nil }
        for label in s.utf8.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false) {
            guard (1...63).contains(label.count) else { return nil }
            for c in label {
                switch c {
                case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "0")...UInt8(ascii: "9"),
                     UInt8(ascii: "-"), UInt8(ascii: "_"): continue
                default: return nil
                }
            }
        }
        return s
    }

    static func isUnder(_ name: String, _ domain: String) -> Bool {
        name == domain || name.hasSuffix("." + domain)
    }

    /// A name that may go in the block list: has a dot, is not an address, is not local.
    public static func blockable(_ raw: some StringProtocol) -> String? {
        guard let name = clean(raw), name.contains("."), IPAddress(name) == nil else { return nil }
        // A last label of digits only is an address in some notation (127.1, 0x7f.1), not a name.
        guard let tld = name.split(separator: ".").last, tld.contains(where: { $0.isLetter }), !tld.hasPrefix("0x")
        else { return nil }
        for local in ["localhost", "local", "localdomain", "internal", "lan", "home.arpa", "in-addr.arpa", "ip6.arpa"]
        where isUnder(name, local) { return nil }
        return name
    }

    /// Outer names that Encrypted Client Hello shows instead of the real one.
    public static func isECHOuter(_ name: String) -> Bool { isUnder(name, "cloudflare-ech.com") }

    /// Why blocking this name could break the Mac or Tailscale, or nil.
    public static func criticalReason(_ name: String) -> String? {
        for d in ["tailscale.com", "tailscale.io", "ts.net"] where isUnder(name, d) {
            return "\(name) belongs to Tailscale. Blocking it can cut off remote access to this Mac."
        }
        for d in ["apple.com", "icloud.com", "apple-dns.net", "aaplimg.com", "mzstatic.com", "cdn-apple.com",
                  "apple-cloudkit.com", "icloud-content.com", "push-apple.com.akadns.net"] where isUnder(name, d) {
            return "\(name) belongs to Apple. Blocking it can break updates, iCloud, notifications or app launches."
        }
        return nil
    }
}
