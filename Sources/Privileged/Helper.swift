// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CHelper
import Foundation

/// The whole administrator helper: connect to the Wherebound that started it, give up
/// everything but reading, answer two kinds of question, and leave when Wherebound does.
package enum Helper {
    package static let folder = "/Library/PrivilegedHelperTools"
    package static let name = "local.wherebound.helper"
    package static var path: String { folder + "/" + name }
    package static let idleLimit = 15.0 * 60, totalLimit = 4.0 * 3600

    package struct Launch: Equatable {
        package let socket: String
        package let client: ProcessKey
        package let uid: UInt32
        package init(socket: String, client: ProcessKey, uid: UInt32) { self.socket = socket; self.client = client; self.uid = uid }

        package var arguments: [String] { [socket, String(client.pid), String(client.startSeconds), String(client.startMicros), String(uid)] }

        package init?(_ a: [String]) {
            func number(_ s: String) -> Int? { (1...12).contains(s.utf8.count) && s.utf8.allSatisfy { (48...57).contains($0) } ? Int(s) : nil }
            guard a.count == 5, a[0].hasPrefix("/"), Channel.address(a[0]) != nil,
                  let pid = number(a[1]), (1...99_999_999).contains(pid), let s = number(a[2]), let us = number(a[3]), us < 1_000_000,
                  let uid = number(a[4]), uid < Int(UInt32.max) else { return nil }
            self.init(socket: a[0], client: ProcessKey(pid: Int32(pid), startSeconds: s, startMicros: us), uid: UInt32(uid))
        }
    }

    package static func run(_ args: [String]) -> Never {
        // A crash must not write memory to disk.
        var none = rlimit(rlim_cur: 0, rlim_max: 0)
        setrlimit(RLIMIT_CORE, &none)
        umask(0o077)
        guard let launch = Launch(args) else { exit(64) }
        if geteuid() == 0 || getuid() == 0 { guard installedSafely() else { exit(77) } }
        guard let fd = connect(launch) else { exit(69) }
        guard wherebound_confine() == 0 else { exit(71) }
        serve(fd, idle: idleLimit, total: totalLimit)
        exit(0)
    }

    /// As root, refuse to run from anywhere an ordinary user could have changed.
    private static func installedSafely() -> Bool {
        guard SystemProcesses().path(getpid()) == path else { return false }
        return [path, folder, "/Library"].allSatisfy { p in
            var s = stat()
            return lstat(p, &s) == 0 && s.st_uid == 0 && s.st_mode & 0o022 == 0 && s.st_mode & S_IFMT != S_IFLNK
        }
    }

    private static func connect(_ l: Launch) -> Int32? {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0, var a = Channel.address(l.socket) else { return nil }
        Channel.quiet(fd)
        let ok = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        // The kernel says who holds the other end. It must be the very process that asked.
        guard ok == 0, let p = Channel.peer(fd), p.pid == l.client.pid, p.uid == l.uid, SystemProcesses().basics(p.pid)?.key == l.client else { close(fd); return nil }
        return fd
    }

    /// Returns when the other side leaves, goes quiet, or sends anything unexpected.
    package static func serve(_ fd: Int32, idle: Double, total: Double) {
        let end = Channel.now() + total
        defer { close(fd) }
        while Channel.now() < end {
            guard let d = try? Channel.receive(on: fd, max: Channel.maxRequest, idle: min(idle, end - Channel.now())), let r = HelperRequest.read(d),
                  let out = try? JSONEncoder().encode(answer(r)), out.count <= Channel.maxReply, (try? Channel.send(out, on: fd)) != nil else { return }
        }
    }

    package static func answer(_ r: HelperRequest) -> HelperReply {
        let sys = SystemProcesses()
        guard sys.basics(r.process.pid)?.key == r.process else { return HelperReply(status: .exited) }
        switch r.kind {
        case .details:
            let args = sys.arguments(r.process.pid), folder = sys.workingDirectory(r.process.pid)
            // The ID could have changed hands in between.
            guard sys.basics(r.process.pid)?.key == r.process else { return HelperReply(status: .exited) }
            return HelperReply(status: .ok, arguments: args, folder: folder)
        case .files:
            switch sys.openFiles(r.process) {
            case .files(let f): return HelperReply(status: .ok, files: Array(f.prefix(4000)))
            case .restricted: return HelperReply(status: .refused)
            case .exited: return HelperReply(status: .exited)
            }
        }
    }
}
