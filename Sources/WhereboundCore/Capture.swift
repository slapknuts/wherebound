// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CSystem
import Foundation

/// Watches DNS and the start of TLS connections with libpcap. Read-only.
final class Capture {
    private let onEvent: (CaptureEvent, Double) -> Void
    private let lock = NSLock()
    private var running: [String: OpaquePointer] = [:]
    private(set) var lastError: String?

    /// Kernel-side filter: DNS, outgoing 443 packets that carry data, the start of QUIC,
    /// and packets that begin like an unencrypted request, greeting or login, or a TLS hello.
    /// Everything else, such as downloads, never reaches this app.
    static let filter: String = {
        let openings = ["GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI", "CONN", "HTTP", "SSH-", "EHLO", "HELO", "220 ", "* OK", "+OK ", "AUTH", "PASS"]
            .map { $0.utf8.reduce(0) { $0 << 8 | UInt32($1) } }
        func begins(_ at: String) -> String {
            (openings.map { "\(at):4]=0x" + String($0, radix: 16) } + ["\(at):2]=0x1603"]).joined(separator: " or ")
        }
        let v4 = "tcp[((tcp[12:1]&0xf0)>>2)", v6 = "ip6[(40+((ip6[52:1]&0xf0)>>2))"
        return """
        (udp port 53) or (udp dst port 443 and udp[8]&0xc0=0xc0) \
        or (ip and tcp dst port 443 and ((ip[2:2] - ((ip[0]&0xf)<<2)) - ((tcp[12]&0xf0)>>2)) != 0) \
        or (ip6 and tcp dst port 443 and (ip6[4:2] - ((ip6[52]&0xf0)>>2)) != 0) \
        or (ip and tcp and (\(begins(v4)))) or (ip6 and ip6[6]=6 and (\(begins(v6))))
        """
    }()

    init(onEvent: @escaping (CaptureEvent, Double) -> Void) { self.onEvent = onEvent }

    var interfaces: [String] { lock.withLock { running.keys.sorted() } }

    /// Real network and tunnel interfaces that carry a usable address (en0, Tailscale's utun).
    static func candidates() -> Set<String> {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var out = Set<String>()
        var cur = head
        while let p = cur {
            defer { cur = p.pointee.ifa_next }
            let name = String(cString: p.pointee.ifa_name)
            guard name.hasPrefix("en") || name.hasPrefix("utun"), p.pointee.ifa_flags & UInt32(IFF_UP) != 0,
                  let sa = p.pointee.ifa_addr else { continue }
            if sa.pointee.sa_family == UInt8(AF_INET) { out.insert(name) }
            else if sa.pointee.sa_family == UInt8(AF_INET6) {
                let linkLocal = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    withUnsafeBytes(of: $0.pointee.sin6_addr) { $0[0] == 0xfe && $0[1] & 0xc0 == 0x80 }
                }
                if !linkLocal { out.insert(name) }
            }
        }
        return out
    }

    /// Packets the system dropped because this app read too slowly.
    var dropped: Int {
        lock.withLock { running.values.reduce(0) { sum, h in var st = pcap_stat(); return pcap_stats(h, &st) == 0 ? sum + Int(st.ps_drop) : sum } }
    }

    /// Starts on new interfaces and stops on ones that went away.
    func refresh() {
        let want = Self.candidates()
        lock.withLock { for (name, handle) in running where !want.contains(name) { pcap_breakloop(handle) } }
        for name in want where lock.withLock({ running[name] == nil }) { start(name) }
    }

    func stop() { lock.withLock { running.values.forEach { pcap_breakloop($0) } } }

    private func start(_ name: String) {
        var err = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        guard let h = pcap_create(name, &err) else { lastError = String(cString: err); return }
        pcap_set_snaplen(h, 4096)
        pcap_set_promisc(h, 0)
        pcap_set_timeout(h, 250)
        pcap_set_immediate_mode(h, 1) // so a short-lived process can still be looked up
        guard pcap_activate(h) >= 0 else {
            lastError = String(cString: pcap_geterr(h)); pcap_close(h); return
        }
        var prog = bpf_program()
        guard pcap_compile(h, &prog, Self.filter, 1, bpf_u_int32.max) == 0 else {
            lastError = String(cString: pcap_geterr(h)); pcap_close(h); return
        }
        let set = pcap_setfilter(h, &prog)
        pcap_freecode(&prog)
        let link: LinkType
        switch pcap_datalink(h) {
        case DLT_EN10MB: link = .ethernet
        case DLT_NULL: link = .null
        case DLT_RAW: link = .raw
        default: pcap_close(h); return
        }
        guard set == 0 else { lastError = String(cString: pcap_geterr(h)); pcap_close(h); return }
        lastError = nil
        lock.withLock { running[name] = h }
        let thread = Thread { [weak self] in
            var reader = PacketReader()
            while true {
                var header: UnsafeMutablePointer<pcap_pkthdr>?
                var data: UnsafePointer<u_char>?
                let r = pcap_next_ex(h, &header, &data)
                if r < 0 { break } // error or breakloop
                guard r == 1, let header, let data else { continue }
                let bytes = Array(UnsafeBufferPointer(start: data, count: Int(header.pointee.caplen)))
                let now = Date().timeIntervalSince1970
                if let e = reader.read(bytes, link: link, now: now) { self?.onEvent(e, now) }
            }
            // Leave the table before closing, so nobody breaks a closed handle.
            if let self { self.lock.withLock { self.running[name] = nil } }
            pcap_close(h)
        }
        thread.name = "capture.\(name)"
        thread.start()
    }
}
