// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import Privileged

public enum AdminFailure: Error, Equatable, LocalizedError {
    case declined, missing, script(Int32), noAnswer, off
    public var errorDescription: String? {
        switch self {
        case .declined: "Administrator access was not given. Everything else keeps working."
        case .missing: "This copy of Wherebound has no helper inside. Build it with scripts/build.sh."
        case .script(92): "The helper changed while it was being installed, so it was not used."
        case .script(90), .script(91), .script(93): "The system's helper folder is not safe to use, so the helper was not started."
        case .script: "macOS could not start the helper."
        case .noAnswer: "The helper did not start."
        case .off: "Administrator access is off."
        }
    }
}

/// One session with the administrator helper. macOS asks for the password; Wherebound never sees it.
public final class AdminSession: @unchecked Sendable {
    public static let reason = "Wherebound wants to read the working folder and open files of programs run by the system or other users. It can only read, and it stops when you quit Wherebound."
    public static let removeReason = "Wherebound wants to remove its administrator helper."
    public static var isInstalled: Bool { FileManager.default.fileExists(atPath: Helper.path) }

    private let queue = DispatchQueue(label: "wherebound.admin", qos: .userInitiated)
    private var fd: Int32 = -1
    private var watch: DispatchSourceRead?
    private let helperUID: UInt32, place: AdminScript.Place
    private let patience: Double
    private let authorize: (_ shell: String, _ prompt: String) throws -> Void
    /// Called when the session ends for any reason.
    public var onEnd: (@Sendable () -> Void)?

    public convenience init() { self.init(helperUID: 0, place: .init(), authorize: Self.askMacOS) }
    /// Tests use their own user and folder, so nothing runs as root.
    init(helperUID: UInt32, place: AdminScript.Place, patience: Double = 10, authorize: @escaping (String, String) throws -> Void) {
        self.helperUID = helperUID; self.place = place; self.patience = patience; self.authorize = authorize
    }
    deinit { if fd >= 0 { close(fd) } }

    /// Blocks until the prompt is answered. Call only from a click.
    public func start(helper: URL = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/WhereboundHelper")) throws {
        try queue.sync {
            guard fd < 0 else { return }
            guard let data = try? Data(contentsOf: helper), !data.isEmpty, let me = SystemProcesses().basics(getpid())?.key else { throw AdminFailure.missing }
            var template = Array((NSTemporaryDirectory() + "wherebound.XXXXXXXX").utf8CString)
            guard mkdtemp(&template) != nil else { throw AdminFailure.noAnswer } // only this user can enter it
            let folder = String(cString: template), path = folder + "/s"
            defer { unlink(path); rmdir(folder) }
            let door = socket(AF_UNIX, SOCK_STREAM, 0)
            guard door >= 0, var a = Channel.address(path) else { throw AdminFailure.noAnswer }
            defer { close(door) }
            Channel.quiet(door)
            let bound = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(door, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
            guard bound == 0, listen(door, 4) == 0 else { throw AdminFailure.noAnswer }
            try authorize(AdminScript.start(source: helper.path, sha256: AdminScript.sha256(data), arguments: Helper.Launch(socket: path, client: me, uid: getuid()).arguments, place: place), Self.reason)
            let end = Channel.now() + patience
            while fd < 0, Channel.now() < end {
                var p = pollfd(fd: door, events: Int16(POLLIN), revents: 0)
                guard poll(&p, 1, 500) > 0 else { continue }
                let c = accept(door, nil, nil)
                guard c >= 0 else { continue }
                Channel.quiet(c)
                // Only the installed helper, running as the expected user, is listened to.
                if let peer = Channel.peer(c), peer.uid == helperUID, SystemProcesses().path(peer.pid).map(Self.real) == Self.real(place.path) { fd = c } else { close(c) }
            }
            guard fd >= 0 else { throw AdminFailure.noAnswer }
            let w = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue), current = fd
            w.setEventHandler { [weak self] in
                var b: UInt8 = 0
                // Answers are read right after each question, so anything here means the helper left.
                if let self, self.fd == current, recv(current, &b, 1, MSG_PEEK | MSG_DONTWAIT) >= 0 || errno != EAGAIN { self.finish() }
            }
            w.setCancelHandler { close(current) }
            w.resume()
            watch = w
        }
    }

    private static func real(_ p: String) -> String { URL(fileURLWithPath: p).resolvingSymlinksInPath().path }

    public var isOn: Bool { queue.sync { fd >= 0 } }
    public func stop() { queue.sync { finish() } }

    private func finish() {
        guard fd >= 0 else { return }
        fd = -1
        watch?.cancel(); watch = nil
        onEnd?()
    }

    private func ask(_ r: HelperRequest) -> HelperReply? {
        queue.sync {
            guard fd >= 0 else { return nil }
            do {
                try Channel.send(JSONEncoder().encode(r), on: fd)
                return try JSONDecoder().decode(HelperReply.self, from: Channel.receive(on: fd, max: Channel.maxReply, idle: 15))
            } catch { finish(); return nil }
        }
    }

    /// The same process with its exact command and folder filled in. Nil when it ended or access stopped.
    public func details(_ p: ProcessDetails) -> ProcessDetails? {
        guard let r = ask(HelperRequest(.details, p.key)), r.status == .ok else { return nil }
        return ProcessDetails(key: p.key, path: p.path, user: p.user, restricted: true, arguments: r.arguments ?? p.arguments, workingDirectory: r.folder, chain: p.chain)
    }

    public func openFiles(_ key: ProcessKey) -> OpenFilesResult {
        guard let r = ask(HelperRequest(.files, key)) else { return .restricted }
        return r.status == .ok ? .files(r.files ?? []) : r.status == .exited ? .exited : .restricted
    }

    public func uninstall() throws {
        stop()
        try authorize(AdminScript.uninstall(place: place), Self.removeReason)
    }

    /// Shows the macOS administrator prompt.
    private static func askMacOS(_ shell: String, _ prompt: String) throws {
        let p = Process(), input = Pipe(), errors = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-"]
        p.standardInput = input; p.standardOutput = FileHandle.nullDevice; p.standardError = errors
        try p.run()
        input.fileHandleForWriting.write(Data(AdminScript.appleScript(shell: shell, prompt: prompt).utf8))
        try? input.fileHandleForWriting.close()
        let text = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        if p.terminationStatus != 0 { throw failure(text) }
    }

    /// osascript ends its message with the number, such as "(-128)" when the user cancels.
    static func failure(_ text: String) -> AdminFailure {
        let n = text.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "(").last.flatMap { Int32($0.dropLast()) } ?? 1
        return n == -128 ? .declined : .script(n)
    }
}
