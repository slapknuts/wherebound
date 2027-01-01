// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CHelper
import Foundation

/// The only two things the helper can be asked. There is no general command.
package struct HelperRequest: Codable, Equatable {
    package enum Kind: String, Codable { case details, files }
    package static let version = 1
    package var version = Self.version
    package let kind: Kind
    package let process: ProcessKey
    package init(_ kind: Kind, _ process: ProcessKey) { self.kind = kind; self.process = process }

    /// Nil for anything unexpected.
    package static func read(_ d: Data) -> HelperRequest? {
        guard let r = try? JSONDecoder().decode(HelperRequest.self, from: d), r.version == version,
              (1...99_999_999).contains(r.process.pid), r.process.startSeconds >= 0, (0..<1_000_000).contains(r.process.startMicros) else { return nil }
        return r
    }
}

package struct HelperReply: Codable, Equatable {
    package enum Status: String, Codable { case ok, exited, refused }
    package var status: Status
    package var arguments: [String]?
    package var folder: String?
    package var files: [OpenFile]?
    package init(status: Status, arguments: [String]? = nil, folder: String? = nil, files: [OpenFile]? = nil) {
        self.status = status; self.arguments = arguments; self.folder = folder; self.files = files
    }
}

/// Length-prefixed messages on a local socket.
package enum Channel {
    package static let maxRequest = 1024, maxReply = 8 << 20
    package enum Failure: Error { case closed, timedOut, tooLong, system(Int32) }

    package static func send(_ d: Data, on fd: Int32, timeout: Double = 10) throws {
        var out = withUnsafeBytes(of: UInt32(d.count).bigEndian) { Data($0) }
        out.append(d)
        var sent = 0
        let end = now() + timeout
        while sent < out.count {
            try wait(fd, POLLOUT, until: end)
            let n = out.withUnsafeBytes { Darwin.send(fd, $0.baseAddress! + sent, out.count - sent, MSG_DONTWAIT) }
            if n > 0 { sent += n } else if n < 0, errno != EAGAIN, errno != EINTR { throw Failure.closed }
        }
    }

    /// `idle` is how long to wait for a message to begin; once begun it must arrive within ten seconds.
    package static func receive(on fd: Int32, max: Int, idle: Double) throws -> Data {
        let head = try read(fd, 4, first: now() + idle)
        let n = head.reduce(0) { $0 << 8 | Int($1) }
        guard n <= max else { throw Failure.tooLong }
        return try read(fd, n, first: now() + 10)
    }

    private static func read(_ fd: Int32, _ count: Int, first: Double) throws -> Data {
        var d = Data(), end = first, buf = [UInt8](repeating: 0, count: 64 * 1024)
        while d.count < count {
            try wait(fd, POLLIN, until: end)
            let n = recv(fd, &buf, min(buf.count, count - d.count), MSG_DONTWAIT)
            if n > 0 { if d.isEmpty { end = now() + 10 }; d.append(contentsOf: buf[..<n]) }
            else if n == 0 { throw Failure.closed } else if errno != EAGAIN, errno != EINTR { throw Failure.closed }
        }
        return d
    }

    private static func wait(_ fd: Int32, _ what: Int32, until end: Double) throws {
        while true {
            let left = end - now()
            guard left > 0 else { throw Failure.timedOut }
            var p = pollfd(fd: fd, events: Int16(what), revents: 0)
            let r = poll(&p, 1, Int32(min(left * 1000 + 1, 60_000)))
            if r > 0 { return }
            if r < 0, errno != EINTR { throw Failure.system(errno) }
        }
    }

    package static func now() -> Double { var t = timespec(); clock_gettime(CLOCK_MONOTONIC, &t); return Double(t.tv_sec) + Double(t.tv_nsec) / 1e9 }

    package static func address(_ path: String) -> sockaddr_un? {
        var a = sockaddr_un()
        let bytes = Array(path.utf8)
        guard !bytes.isEmpty, !bytes.contains(0), bytes.count < MemoryLayout.size(ofValue: a.sun_path) else { return nil }
        a.sun_family = sa_family_t(AF_UNIX)
        a.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &a.sun_path) { $0.copyBytes(from: bytes) }
        return a
    }

    package static func peer(_ fd: Int32) -> (pid: Int32, uid: UInt32)? {
        var pid: pid_t = 0, uid: uid_t = 0
        return wherebound_peer(fd, &pid, &uid) == 0 ? (pid, uid) : nil
    }

    package static func quiet(_ fd: Int32) { var on: Int32 = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, 4); _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }
}
