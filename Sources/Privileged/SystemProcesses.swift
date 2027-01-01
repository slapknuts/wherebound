// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CHelper
import Foundation

/// A process ID alone is reused over time; with the start time it is unique.
public struct ProcessKey: Hashable, Codable, Sendable {
    public let pid: Int32
    public let startSeconds: Int
    public let startMicros: Int
    public init(pid: Int32, startSeconds: Int, startMicros: Int) { self.pid = pid; self.startSeconds = startSeconds; self.startMicros = startMicros }
    public var started: Date { Date(timeIntervalSince1970: Double(startSeconds) + Double(startMicros) / 1e6) }
}

package struct ProcessBasics: Equatable {
    package let key: ProcessKey, parent: Int32, uid: UInt32, shortName: String
    package init(key: ProcessKey, parent: Int32, uid: UInt32, shortName: String) { self.key = key; self.parent = parent; self.uid = uid; self.shortName = shortName }
}

/// Direct system calls. They return more when the caller is root.
package struct SystemProcesses {
    package init() {}
    package var ownUser: UInt32 { getuid() }

    package func basics(_ pid: Int32) -> ProcessBasics? {
        var k = kinfo_proc(), size = MemoryLayout<kinfo_proc>.stride
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &k, &size, nil, 0) == 0, size >= MemoryLayout<kinfo_proc>.size, k.kp_proc.p_pid == pid else { return nil }
        let t = k.kp_proc.p_un.__p_starttime
        let short = withUnsafeBytes(of: k.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        return ProcessBasics(key: ProcessKey(pid: pid, startSeconds: Int(t.tv_sec), startMicros: Int(t.tv_usec)),
                             parent: k.kp_eproc.e_ppid, uid: k.kp_eproc.e_ucred.cr_uid, shortName: short)
    }

    package func path(_ pid: Int32) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        return proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : nil
    }

    package func arguments(_ pid: Int32) -> [String]? {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = Self.argMax
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size <= buf.count else { return nil }
        return ProcessArguments.parse(Array(buf[..<size]))
    }

    private static let argMax: Int = {
        var mib = [CTL_KERN, KERN_ARGMAX], v: Int32 = 0, size = MemoryLayout<Int32>.size
        return sysctl(&mib, 2, &v, &size, nil, 0) == 0 && v > 0 ? min(Int(v), 4 << 20) : 1 << 20
    }()

    package func workingDirectory(_ pid: Int32) -> String? {
        var v = proc_vnodepathinfo()
        let want = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &v, want) == want else { return nil }
        let p = string(v.pvi_cdir.vip_path)
        return p.isEmpty ? nil : p
    }

    package func userName(_ uid: UInt32) -> String {
        var pw = passwd(), found: UnsafeMutablePointer<passwd>?, buf = [CChar](repeating: 0, count: 4096)
        guard getpwuid_r(uid, &pw, &buf, buf.count, &found) == 0, found != nil, let n = pw.pw_name else { return "user \(uid)" }
        return String(cString: n)
    }
}

public struct OpenFile: Equatable, Codable, Identifiable, Sendable {
    public let path: String
    public let writable: Bool
    public var id: String { path }
    public init(path: String, writable: Bool) { self.path = path; self.writable = writable }

    /// System libraries, caches and temporary databases that say little about what a program does.
    public var isSystem: Bool {
        ["/System/", "/usr/lib/", "/usr/share/", "/Library/Apple/", "/Library/Caches/", "/private/var/db/", "/private/var/folders/", "/dev/"].contains(where: path.hasPrefix)
            || path.contains("/Library/Caches/") || path.hasSuffix(".dylib") || path.contains("/Frameworks/")
    }
}

public enum OpenFilesResult: Equatable, Sendable { case files([OpenFile]), restricted, exited }

extension SystemProcesses {
    package func string<T>(_ tuple: T) -> String {
        withUnsafeBytes(of: tuple) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }

    /// Regular files the process has open right now.
    package func openFiles(_ key: ProcessKey) -> OpenFilesResult {
        guard let b = basics(key.pid), b.key == key else { return .exited }
        guard geteuid() == 0 || b.uid == ownUser else { return .restricted }
        let size = proc_pidinfo(key.pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0 else { return basics(key.pid)?.key == key ? .restricted : .exited }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.stride)
        let got = proc_pidinfo(key.pid, PROC_PIDLISTFDS, 0, &fds, size)
        var found: [String: Bool] = [:]
        for fd in fds.prefix(max(0, Int(got)) / MemoryLayout<proc_fdinfo>.stride).prefix(20_000) where fd.proc_fdtype == UInt32(PROX_FDTYPE_VNODE) {
            var v = vnode_fdinfowithpath()
            let want = Int32(MemoryLayout<vnode_fdinfowithpath>.size)
            guard proc_pidfdinfo(key.pid, fd.proc_fd, PROC_PIDFDVNODEPATHINFO, &v, want) == want,
                  v.pvip.vip_vi.vi_stat.vst_mode & UInt16(S_IFMT) == UInt16(S_IFREG) else { continue }
            let path = string(v.pvip.vip_path)
            if !path.isEmpty { found[path] = (found[path] ?? false) || v.pfi.fi_openflags & UInt32(FWRITE) != 0 }
        }
        // The ID could have changed hands during the loop.
        guard basics(key.pid)?.key == key else { return .exited }
        return .files(found.map { OpenFile(path: $0.key, writable: $0.value) }.sorted { $0.path.localizedStandardCompare($1.path) == .orderedAscending })
    }
}
