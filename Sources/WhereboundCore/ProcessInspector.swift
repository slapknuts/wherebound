// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
@_exported import Privileged

public struct ProcessDetails: Equatable, Sendable {
    public struct Link: Equatable, Sendable {
        public let pid: Int32
        public let name: String
        public init(pid: Int32, name: String) { self.pid = pid; self.name = name }
    }
    public let key: ProcessKey
    public var path: String?
    public var user: String
    /// Another user runs it: macOS hides its folder and open files, and the command comes from ps.
    public var restricted: Bool
    /// As launched. May hold secrets: show `command(revealed:)` instead.
    public var arguments: [String]?
    public var maskedArguments: [String]?
    public var workingDirectory: String?
    public var script: ScriptRef?
    /// Oldest first, ending with this process.
    public var chain: [Link]

    public init(key: ProcessKey, path: String?, user: String, restricted: Bool, arguments: [String]?, workingDirectory: String?, chain: [Link] = []) {
        self.key = key; self.path = path; self.user = user; self.restricted = restricted
        self.arguments = arguments; self.workingDirectory = workingDirectory; self.chain = chain
        maskedArguments = arguments.map(Secrets.masked)
        script = arguments.flatMap { Interpreter.script(program: Self.program(path, $0), args: $0, cwd: workingDirectory) }
    }

    /// The name people typed ("python3") when it is a known interpreter, else the file's own name.
    static func program(_ path: String?, _ args: [String]) -> String {
        let typed = ((args.first ?? "") as NSString).lastPathComponent
        let real = ((path ?? typed) as NSString).lastPathComponent
        return Interpreter.isInterpreter(real) && Interpreter.isInterpreter(typed) ? typed : real
    }
    public var programName: String { Untrusted.clean(Self.program(path, arguments ?? []), limit: 80) }

    public var hasHiddenSecrets: Bool { arguments != maskedArguments }

    public func command(revealed: Bool) -> String? {
        (revealed ? arguments : maskedArguments).map { Untrusted.clean(ProcessArguments.line($0), limit: 16_384) }
    }

    /// "python3 · backup.py" or "curl · https://example.com". Nil when it would add nothing.
    public var summary: String? {
        guard let masked = maskedArguments else { return nil }
        switch script {
        case .file(let f): return Untrusted.clean("\(programName) · \(Secrets.text((f as NSString).lastPathComponent))", limit: 100)
        case .module(let m): return Untrusted.clean("\(programName) · \(Secrets.text(m))", limit: 100)
        case .inline: return "\(programName) · inline code"
        case nil: break
        }
        // Apps are clear from their name; plain tools are not.
        guard masked.count > 1, path.flatMap(Processes.enclosingBundle) == nil else { return nil }
        return Untrusted.clean("\(programName) · \(ProcessArguments.line(Array(masked.dropFirst())))", limit: 100)
    }

    /// Text that search may match. Hidden secrets are not in it.
    public var searchText: String {
        var parts = [path, command(revealed: false), workingDirectory].compactMap { $0 }
        if case .file(let f) = script { parts.append(f) }
        return parts.joined(separator: "\n")
    }
}

/// The system calls, behind a protocol so tests can stage exits and reused IDs.
protocol ProcessSource {
    func basics(_ pid: Int32) -> ProcessBasics?
    func path(_ pid: Int32) -> String?
    func arguments(_ pid: Int32) -> [String]?
    func workingDirectory(_ pid: Int32) -> String?
    func userName(_ uid: UInt32) -> String
    var ownUser: UInt32 { get }
    /// The command as /bin/ps shows it to everyone, for programs of other users.
    func publicCommand(_ pid: Int32) -> String?
}

extension ProcessSource { func publicCommand(_ pid: Int32) -> String? { nil } }

extension SystemProcesses: ProcessSource {
    /// ps may read every user's command line, and any user may run ps. It shows no environment.
    func publicCommand(_ pid: Int32) -> String? {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/ps")
        p.arguments = ["-ww", "-o", "args=", "-p", String(pid)]
        p.environment = [:]
        p.standardOutput = pipe; p.standardError = FileHandle.nullDevice; p.standardInput = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let s = String(decoding: d.prefix(64 * 1024), as: UTF8.self).trimmingCharacters(in: .newlines)
        return s.isEmpty ? nil : s
    }
}

/// Reads and remembers process details. Use from one queue.
struct ProcessInspector {
    private let source: ProcessSource
    private var cache: [ProcessKey: ProcessDetails] = [:]
    private var names: [Int32: (key: ProcessKey, short: String)] = [:]
    private let maxCache = 2048

    init(source: ProcessSource = SystemProcesses()) { self.source = source }

    /// `expected` is nettop's name for the process. If the ID now belongs to something
    /// else, nothing is returned rather than the wrong command.
    mutating func details(_ pid: Int32, expected: String? = nil) -> ProcessDetails? {
        guard pid > 0 else { return nil }
        func matches(_ short: String) -> Bool { expected.map { $0.prefix(15) == short.prefix(15) } ?? true }
        guard let b = source.basics(pid) else {
            // Gone. Use what was read while it ran, if the name still fits.
            guard expected != nil, let old = names[pid], matches(old.short) else { return nil }
            return cache[old.key]
        }
        guard matches(b.shortName) else {
            if let old = names[pid], old.key != b.key, matches(old.short) { return cache[old.key] }
            return nil
        }
        return read(b, depth: 0)
    }

    /// ps joins the arguments with spaces, so this is close but not exact.
    private func publicArguments(_ b: ProcessBasics, _ path: String?) -> [String]? {
        guard let line = source.publicCommand(b.key.pid), source.basics(b.key.pid)?.key == b.key else { return nil }
        // Paths of programs often contain spaces; keep the program itself whole.
        if let path, line == path || line.hasPrefix(path + " ") { return [path] + line.dropFirst(path.count).split(separator: " ").map(String.init) }
        return line.split(separator: " ").map(String.init)
    }

    private mutating func read(_ b: ProcessBasics, depth: Int) -> ProcessDetails {
        let path = source.path(b.key.pid)
        // The same process can switch programs (a shell that runs "exec curl").
        if let known = cache[b.key], known.path == path, names[b.key.pid]?.short == b.shortName { return known }
        let restricted = b.uid != source.ownUser
        var d = ProcessDetails(key: b.key, path: path, user: source.userName(b.uid), restricted: restricted,
                               arguments: restricted ? publicArguments(b, path) : source.arguments(b.key.pid),
                               workingDirectory: restricted ? nil : source.workingDirectory(b.key.pid))
        var chain: [ProcessDetails.Link] = []
        if depth < 24, b.parent > 0, b.parent != b.key.pid, let p = source.basics(b.parent),
           // A parent that started later is a reused ID, not the real parent.
           (p.key.startSeconds, p.key.startMicros) <= (b.key.startSeconds, b.key.startMicros) {
            chain = read(p, depth: depth + 1).chain
        }
        var name = Processes.enclosingBundle(path ?? "") != nil && d.script == nil
            ? Processes.identity(path: path, fallback: b.shortName).name : (path == nil ? b.shortName : d.programName)
        if case .file(let f) = d.script { name += " " + Secrets.text((f as NSString).lastPathComponent) }
        d.chain = chain + [.init(pid: b.key.pid, name: Untrusted.clean(name, limit: 80))]
        if cache.count >= maxCache { cache.removeAll(); names.removeAll() }
        cache[b.key] = d
        names[b.key.pid] = (b.key, b.shortName)
        return d
    }
}

/// launchd job names by process ID. One launchctl run covers every process; cached for a minute.
public actor LaunchdLabels {
    public static let shared = LaunchdLabels()
    private var labels: [Int32: String] = [:]
    private var read = Date.distantPast

    /// The job of this process, or of the closest ancestor that is one.
    public func label(for d: ProcessDetails) -> String? {
        if Date().timeIntervalSince(read) > 60 {
            labels = Self.parse(Self.run(["print", "system"])).merging(Self.parse(Self.run(["list"]))) { $1 }
            read = Date()
        }
        return d.chain.reversed().lazy.compactMap { self.labels[$0.pid] }.first
    }

    /// Both commands print "pid  status  label" rows.
    static func parse(_ text: String) -> [Int32: String] {
        var out: [Int32: String] = [:]
        for line in text.split(separator: "\n") {
            let f = line.split(whereSeparator: \.isWhitespace)
            if f.count == 3, let pid = Int32(f[0]), pid > 0, f[2].contains(".") { out[pid] = Untrusted.clean(String(f[2]), limit: 200) }
        }
        return out
    }

    private static func run(_ args: [String]) -> String {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = args
        p.standardOutput = pipe; p.standardError = FileHandle.nullDevice; p.standardInput = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return "" }
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(decoding: d, as: UTF8.self)
    }
}
