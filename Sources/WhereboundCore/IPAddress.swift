// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// An IPv4 or IPv6 address as plain bits, so it hashes fast and holds no strings.
public struct IPAddress: Hashable, Comparable, Sendable, CustomStringConvertible {
    public let isV6: Bool
    public let hi: UInt64
    public let lo: UInt64

    private init(isV6: Bool, hi: UInt64, lo: UInt64) { self.isV6 = isV6; self.hi = hi; self.lo = lo }

    public init(v4: UInt32) { self.init(isV6: false, hi: 0, lo: UInt64(v4)) }

    public init(v6Hi: UInt64, lo v6Lo: UInt64) {
        // ::ffff:a.b.c.d is IPv4 in disguise; treat it as IPv4 everywhere.
        if v6Hi == 0, v6Lo >> 32 == 0xffff { self.init(v4: UInt32(truncatingIfNeeded: v6Lo)) }
        else { self.init(isV6: true, hi: v6Hi, lo: v6Lo) }
    }

    /// 4 or 16 bytes in network order.
    public init?(bytes: ArraySlice<UInt8>) {
        func u64(_ s: ArraySlice<UInt8>) -> UInt64 { s.reduce(0) { $0 << 8 | UInt64($1) } }
        switch bytes.count {
        case 4: self.init(v4: UInt32(truncatingIfNeeded: u64(bytes)))
        case 16: self.init(v6Hi: u64(bytes.prefix(8)), lo: u64(bytes.suffix(8)))
        default: return nil
        }
    }

    /// Strict text form. A "%en0" scope is dropped; "1.2.3.4/0" and the like are refused.
    public init?(_ text: some StringProtocol) {
        let bare = String(text.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
        var a4 = in_addr(), a6 = in6_addr()
        if inet_pton(AF_INET, bare, &a4) == 1 {
            self.init(v4: UInt32(bigEndian: a4.s_addr))
        } else if inet_pton(AF_INET6, bare, &a6) == 1 {
            let b = withUnsafeBytes(of: &a6) { Array($0) }
            self.init(bytes: b[...])
        } else { return nil }
    }

    public var bytes: [UInt8] {
        if !isV6 { return (0..<4).map { UInt8(truncatingIfNeeded: lo >> (24 - 8 * UInt64($0))) } }
        return [hi, lo].flatMap { w in (0..<8).map { UInt8(truncatingIfNeeded: w >> (56 - 8 * UInt64($0))) } }
    }

    public var description: String {
        var b = bytes
        var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(isV6 ? AF_INET6 : AF_INET, &b, &out, socklen_t(out.count))
        return String(cString: out)
    }

    public static func < (a: IPAddress, b: IPAddress) -> Bool {
        if a.isV6 != b.isV6 { return !a.isV6 }
        return (a.hi, a.lo) < (b.hi, b.lo)
    }

    func inPrefix(_ base: IPAddress, _ length: Int) -> Bool {
        guard isV6 == base.isV6 else { return false }
        if !isV6 { return length == 0 || (lo ^ base.lo) >> UInt64(32 - length) == 0 }
        if length <= 64 { return length == 0 || (hi ^ base.hi) >> UInt64(64 - length) == 0 }
        return hi == base.hi && (length == 128 ? lo == base.lo : (lo ^ base.lo) >> UInt64(128 - length) == 0)
    }

    private static func ranges(_ list: [String]) -> [(IPAddress, Int)] {
        list.map { let p = $0.split(separator: "/"); return (IPAddress(p[0])!, Int(p[1])!) }
    }

    private static let nonPublic = ranges([
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "::/96", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
    ])

    /// Address blocks that Apple itself announces: push, updates, iCloud, certificate checks.
    private static let apple = ranges(["17.0.0.0/8", "2620:149::/32", "2403:300::/32", "2a01:b740::/32"])

    /// True only for addresses on the open internet. Loopback, LAN, link-local,
    /// Tailscale's 100.64.0.0/10, multicast, unspecified and reserved are all false.
    public var isPublic: Bool {
        if isV6 {
            // IPv4 embedded in 6to4 and NAT64 addresses must be public as well.
            if hi >> 48 == 0x2002 { return IPAddress(v4: UInt32(truncatingIfNeeded: hi >> 16)).isPublic }
            if hi == 0x0064_ff9b_0000_0000 { return IPAddress(v4: UInt32(truncatingIfNeeded: lo)).isPublic }
        }
        return !Self.nonPublic.contains { inPrefix($0.0, $0.1) }
    }

    public var isApple: Bool { Self.apple.contains { inPrefix($0.0, $0.1) } }
}
