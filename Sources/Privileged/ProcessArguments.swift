// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// Reads the buffer of sysctl KERN_PROCARGS2:
/// argc (Int32) · program path · zero padding · argc strings · environment.
/// The environment follows directly, so parsing stops at argc strings and never returns it.
public enum ProcessArguments {
    static let maxArguments = 1024, maxLength = 8192, maxTotal = 64 * 1024

    /// Variables found in nearly every environment. Seeing one where an argument should be
    /// means the process rewrote its arguments and the count now runs into the environment.
    private static let environment = ["PATH=", "HOME=", "USER=", "LOGNAME=", "SHELL=", "TMPDIR=", "PWD=", "LANG=", "TERM=",
                                      "SSH_AUTH_SOCK=", "XPC_SERVICE_NAME=", "XPC_FLAGS=", "__CF_USER_TEXT_ENCODING=", "__CFBundleIdentifier="]

    public static func parse(_ b: [UInt8]) -> [String]? {
        guard b.count > 4 else { return nil }
        let argc = Int(Int32(bitPattern: UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24))
        guard argc > 0, argc <= 1 << 20, let pathEnd = b[4...].firstIndex(of: 0) else { return nil }
        let path = String(decoding: b[4..<pathEnd], as: UTF8.self)
        guard var i = b[pathEnd...].firstIndex(where: { $0 != 0 }) else { return nil }
        var args: [String] = [], total = 0
        while args.count < min(argc, maxArguments), i < b.count {
            guard let end = b[i...].firstIndex(of: 0) else { break } // cut short: drop the partial one
            total += end - i
            guard total <= maxTotal else { break }
            let arg = String(decoding: b[i..<min(end, i + maxLength)], as: UTF8.self) + (end - i > maxLength ? "…" : "")
            if !args.isEmpty, environment.contains(where: arg.hasPrefix) { break }
            args.append(arg)
            i = end + 1
        }
        guard let first = args.first else { return nil }
        // "nginx: worker process" style titles overwrite the arguments; what follows is not reliable.
        if first.contains(" "), first != path, (first as NSString).lastPathComponent != (path as NSString).lastPathComponent { return [first] }
        while args.count > 1, args.last == "" { args.removeLast() }
        return args
    }

    /// One line that could be pasted into a shell.
    public static func line(_ args: [String]) -> String {
        args.map { a in
            let plain = !a.isEmpty && a.unicodeScalars.allSatisfy { $0.properties.isAlphabetic || $0.properties.numericType != nil || "-_./:=@%+,~•…".unicodeScalars.contains($0) }
            return plain ? a : "'" + a.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }.joined(separator: " ")
    }
}
