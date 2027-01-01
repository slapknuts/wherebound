// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore
import Privileged

/// Runs the real helper and the real scripts, but as the current user in a temporary folder.
final class AdminTests: XCTestCase {
    var folder: URL!
    var built: URL { Bundle(for: Self.self).bundleURL.deletingLastPathComponent().appendingPathComponent("WhereboundHelper") }
    var me: ProcessKey { SystemProcesses().basics(getpid())!.key }
    var place: AdminScript.Place { .init(folder: folder.path, name: "it's a helper", owner: "\(getuid()):\(getgid())") }

    override func setUpWithError() throws {
        folder = URL(fileURLWithPath: NSTemporaryDirectory()).resolvingSymlinksInPath().appendingPathComponent("wherebound-admin-\(UUID())")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
    }
    override func tearDown() { try? FileManager.default.removeItem(at: folder) }

    static func sh(_ script: String) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh"); p.arguments = ["-c", script]
        p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        if p.terminationStatus != 0 { throw AdminFailure.script(p.terminationStatus) }
    }
    func session(_ run: @escaping (String) throws -> Void = { try AdminTests.sh($0) }) -> AdminSession {
        AdminSession(helperUID: getuid(), place: place, patience: 2) { shell, _ in try run(shell) }
    }
    func helpers() -> [Int32] { Processes.allPIDs().filter { Processes.path($0)?.contains(folder.lastPathComponent) == true } }
    func eventually(_ what: () -> Bool) -> Bool { for _ in 0..<60 { if what() { return true }; usleep(50_000) }; return false }

    func testWholeSession() throws {
        let s = session(), ended = expectation(description: "ended")
        s.onEnd = { ended.fulfill() }
        try s.start(helper: built)
        XCTAssertTrue(s.isOn)
        let pid = try XCTUnwrap(helpers().first)
        // The same answers as reading directly.
        let p = ProcessDetails(key: me, path: "/x", user: "sam", restricted: true, arguments: nil, workingDirectory: nil)
        let d = s.details(p)
        XCTAssertEqual(d?.arguments, SystemProcesses().arguments(getpid()))
        XCTAssertEqual(d?.workingDirectory, FileManager.default.currentDirectoryPath)
        let file = folder.appendingPathComponent("open.txt"); try Data("x".utf8).write(to: file)
        let h = try FileHandle(forReadingFrom: file); defer { try? h.close() }
        guard case .files(let f) = s.openFiles(me) else { return XCTFail() }
        XCTAssertTrue(f.contains { $0.path.hasSuffix(file.path) && !$0.writable })
        XCTAssertEqual(s.openFiles(ProcessKey(pid: getpid(), startSeconds: 1, startMicros: 0)), .exited, "a reused ID gets no answer")
        // The system itself confirms what the helper gave up.
        typealias Check = @convention(c) (pid_t, UnsafePointer<CChar>, Int32) -> Int32
        let check = unsafeBitCast(try XCTUnwrap(dlsym(dlopen(nil, RTLD_NOW), "sandbox_check")), to: Check.self)
        for op in ["network-outbound", "network-bind", "file-write-create", "file-write-data", "process-fork", "signal"] { XCTAssertEqual(check(pid, op, 0), 1, op) }
        XCTAssertEqual(check(getpid(), "network-outbound", 0), 0, "the check itself can tell the difference")
        s.stop()
        wait(for: [ended], timeout: 2)
        XCTAssertFalse(s.isOn); XCTAssertNil(s.details(p))
        XCTAssertTrue(eventually { helpers().isEmpty }, "the helper leaves with Wherebound")
    }

    func testHelperKilledEndsSession() throws {
        let s = session(), ended = expectation(description: "ended")
        s.onEnd = { ended.fulfill() }
        try s.start(helper: built)
        kill(try XCTUnwrap(helpers().first), SIGKILL)
        wait(for: [ended], timeout: 3)
        XCTAssertFalse(s.isOn)
    }

    func testInstallReplacesChangedHelper() throws {
        try Data("#!/bin/sh\ntouch \(folder.path)/ran\n".utf8).write(to: URL(fileURLWithPath: place.path))
        chmod(place.path, 0o755)
        let s = session(); try s.start(helper: built); defer { s.stop() }
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: place.path)), try Data(contentsOf: built))
        XCTAssertFalse(FileManager.default.fileExists(atPath: folder.path + "/ran"))
        var st = stat(); lstat(place.path, &st); XCTAssertEqual(st.st_mode & 0o777, 0o755)
    }

    func testUnsafePlacesAreRefused() throws {
        func code(_ p: AdminScript.Place, hash: String? = nil) -> AdminFailure? {
            let sum = hash ?? AdminScript.sha256(try! Data(contentsOf: built))
            do { try Self.sh(AdminScript.start(source: built.path, sha256: sum, arguments: [], place: p)); return nil } catch { return error as? AdminFailure }
        }
        XCTAssertEqual(code(place, hash: String(repeating: "0", count: 64)), .script(92), "changed during the copy")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path), [], "nothing left behind")
        chmod(folder.path, 0o777); XCTAssertEqual(code(place), .script(90)); chmod(folder.path, 0o775); XCTAssertEqual(code(place), .script(90)); chmod(folder.path, 0o755)
        let link = folder.appendingPathComponent("link"), target = folder.appendingPathComponent("target")
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        var p = place; p.folder = link.path; XCTAssertEqual(code(p), .script(90), "a link in place of the folder")
        p = place; p.owner = "0:0"; XCTAssertEqual(code(p), .script(90), "a folder root does not own")
        // A link in place of the helper is replaced, never followed.
        let victim = folder.appendingPathComponent("victim"); try Data("keep".utf8).write(to: victim)
        try FileManager.default.createSymbolicLink(atPath: place.path, withDestinationPath: victim.path)
        XCTAssertNil(code(place)); XCTAssertEqual(try String(contentsOf: victim, encoding: .utf8), "keep")
    }

    func testHelperAnswersOnlyTheOneWhoAsked() throws {
        // Arguments that name another process as the client: the helper must leave without a word.
        let s = session { try AdminTests.sh($0.replacingOccurrences(of: "'\(getpid())'", with: "'1'")) }
        XCTAssertThrowsError(try s.start(helper: built)) { XCTAssertEqual($0 as? AdminFailure, .noAnswer) }
        XCTAssertTrue(helpers().isEmpty)
    }
    func testImpostorIsIgnored() throws {
        // Another program of the same user connects instead of the helper.
        let s = session { shell in
            let socket = try XCTUnwrap(shell.components(separatedBy: "\"$F\" '").last?.components(separatedBy: "'").first)
            try AdminTests.sh("(sleep 1 | /usr/bin/nc -U '\(socket)') >/dev/null 2>&1 &")
        }
        XCTAssertThrowsError(try s.start(helper: built)) { XCTAssertEqual($0 as? AdminFailure, .noAnswer) }
    }
    func testDeclinedPrompt() {
        let s = session { _ in throw AdminSession.failure("0:30: execution error: User canceled. (-128)\n") }
        XCTAssertThrowsError(try s.start(helper: built)) { XCTAssertEqual($0 as? AdminFailure, .declined) }
        XCTAssertFalse(s.isOn)
        XCTAssertEqual(AdminSession.failure("0:1: execution error: exited (92)"), .script(92)); XCTAssertEqual(AdminSession.failure(""), .script(1))
    }

    func testArgumentsAreStrict() {
        let good = Helper.Launch(socket: "/tmp/s", client: me, uid: 501)
        XCTAssertEqual(Helper.Launch(good.arguments), good)
        for (i, bad) in [(0, "s"), (0, ""), (0, "/" + String(repeating: "a", count: 200)), (1, "0"), (1, "-1"), (1, "1 "), (1, "99999999999"), (2, "x"), (3, "1000000"), (4, "+1"), (4, "4294967295")] {
            var a = good.arguments; a[i] = bad; XCTAssertNil(Helper.Launch(a), "\(i) \(bad)")
        }
        XCTAssertNil(Helper.Launch([])); XCTAssertNil(Helper.Launch(good.arguments + ["x"]))
    }
    func testRequestsAreStrict() throws {
        let good = try JSONEncoder().encode(HelperRequest(.details, me))
        XCTAssertNotNil(HelperRequest.read(good))
        let text = String(decoding: good, as: UTF8.self)
        for (a, b) in [("details", "run"), ("\"version\":1", "\"version\":2"), ("\"pid\":\(getpid())", "\"pid\":0"), ("\"pid\":\(getpid())", "\"pid\":-5"), ("{", "[")] {
            XCTAssertNil(HelperRequest.read(Data(text.replacingOccurrences(of: a, with: b).utf8)), b)
        }
    }
    func serving(idle: Double = 5, _ use: (Int32) -> Void) {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        fds.forEach(Channel.quiet)
        let other = fds[1], done = expectation(description: "helper left")
        Thread.detachNewThread { Helper.serve(other, idle: idle, total: 60); done.fulfill() }
        use(fds[0])
        wait(for: [done], timeout: 5)
        close(fds[0])
    }
    func testGarbageEndsTheHelper() {
        for bad in [[0xff, 0xff, 0xff, 0xff], [0, 0, 4, 1], [0, 0, 0, 0], [0, 0, 0, 2, 0x7b, 0x7d]] as [[UInt8]] {
            serving { fd in
                _ = bad.withUnsafeBytes { send(fd, $0.baseAddress, bad.count, 0) }
                XCTAssertNil(try? Channel.receive(on: fd, max: 100, idle: 3))
            }
        }
    }
    func testIdleHelperLeaves() { serving(idle: 0.2) { _ in } }

    func testQuoting() throws {
        let nasty = "a'b\"c\\d$(touch x)`e`\n;f"
        let out = Pipe(), p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh"); p.arguments = ["-c", "printf %s " + AdminScript.quote(nasty)]; p.standardOutput = out
        try p.run(); XCTAssertEqual(String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self), nasty)
        // The AppleScript layer, compared by AppleScript itself. Nothing is elevated.
        let text = AdminScript.appleScript(shell: nasty, prompt: "x")
        let literal = try XCTUnwrap(text.components(separatedBy: " with prompt ").first).dropFirst("do shell script ".count)
        var e: NSDictionary?
        XCTAssertEqual(NSAppleScript(source: "return " + literal)?.executeAndReturnError(&e).stringValue, nasty)
        XCTAssertTrue(text.hasSuffix("with administrator privileges"))
    }
    func testPublicCommandOfSystemProcess() {
        var i = ProcessInspector()
        let d = i.details(1)
        XCTAssertEqual(d?.restricted, true); XCTAssertEqual(d?.arguments?.first, "/sbin/launchd"); XCTAssertNil(d?.workingDirectory)
    }
}
