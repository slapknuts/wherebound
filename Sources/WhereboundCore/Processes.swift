// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CSystem
import Foundation

public struct AppIdentity: Hashable, Sendable {
    public let name: String
    /// The .app to take the icon from, when there is one.
    public let bundlePath: String?
    public let executablePath: String?
    public init(name: String, bundlePath: String?, executablePath: String?) {
        self.name = name; self.bundlePath = bundlePath; self.executablePath = executablePath
    }
}

public enum Processes {
    public static func path(_ pid: Int32) -> String? { SystemProcesses().path(pid) }
    public static func openFiles(_ key: ProcessKey) -> OpenFilesResult { SystemProcesses().openFiles(key) }

    public static func allPIDs() -> [Int32] {
        let n = proc_listallpids(nil, 0)
        guard n > 0 else { return [] }
        var pids = [Int32](repeating: 0, count: Int(n) + 64)
        let got = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size))
        return Array(pids.prefix(max(0, Int(got))))
    }

    /// The outermost .app around an executable, so "Chrome Helper" becomes "Google Chrome".
    static func enclosingBundle(_ path: String) -> String? {
        let parts = path.split(separator: "/", omittingEmptySubsequences: true)
        // Skip the executable itself. Python.app inside Python.framework is fine: it is the app.
        guard let i = parts.dropLast().firstIndex(where: { $0.hasSuffix(".app") || $0.hasSuffix(".systemextension") }) else { return nil }
        return "/" + parts[...i].joined(separator: "/")
    }

    public static func identity(path: String?, fallback: String) -> AppIdentity {
        guard let path else { return AppIdentity(name: fallback, bundlePath: nil, executablePath: nil) }
        let file = (path as NSString).lastPathComponent
        if file.hasPrefix("com.apple.WebKit") {
            return AppIdentity(name: "Safari and WebKit apps", bundlePath: nil, executablePath: path)
        }
        guard let bundle = enclosingBundle(path) else { return AppIdentity(name: file, bundlePath: nil, executablePath: path) }
        let info = Bundle(path: bundle)
        let name = (info?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? (info?.object(forInfoDictionaryKey: "CFBundleName") as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? ((bundle as NSString).lastPathComponent as NSString).deletingPathExtension
        return AppIdentity(name: name, bundlePath: bundle, executablePath: path)
    }

    /// Finds which of the user's own processes holds a TCP connection. Needs no root,
    /// but macOS only answers for processes of the same user. Newest processes first,
    /// because this is for commands that come and go between two nettop samples.
    static func owner(of key: FlowKey) -> Int32? {
        for pid in allPIDs().sorted(by: >) where pid > 0 {
            let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard size > 0 else { continue }
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.stride)
            let got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, size)
            guard got > 0 else { continue }
            for fd in fds.prefix(Int(got) / MemoryLayout<proc_fdinfo>.stride) where fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
                var info = socket_fdinfo()
                let want = Int32(MemoryLayout<socket_fdinfo>.size)
                guard proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &info, want) == want,
                      info.psi.soi_kind == Int32(SOCKINFO_TCP) else { continue }
                let s = info.psi.soi_proto.pri_tcp.tcpsi_ini
                if UInt16(truncatingIfNeeded: s.insi_lport).byteSwapped == key.local.port,
                   UInt16(truncatingIfNeeded: s.insi_fport).byteSwapped == key.remote.port { return pid }
            }
        }
        return nil
    }
}
