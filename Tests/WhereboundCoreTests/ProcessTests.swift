// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

final class ArgumentParserTests: XCTestCase {
    func buffer(argc: Int32, path: String, padding: Int = 3, _ strings: [String]) -> [UInt8] {
        withUnsafeBytes(of: argc.littleEndian) { Array($0) } + Array(path.utf8) + [UInt8](repeating: 0, count: padding) + strings.flatMap { Array($0.utf8) + [0] }
    }

    func testStopsBeforeEnvironment() {
        let b = buffer(argc: 3, path: "/usr/bin/curl", ["curl", "-s", "https://example.com", "MY_TOKEN=hunter2", "PATH=/bin"])
        XCTAssertEqual(ProcessArguments.parse(b), ["curl", "-s", "https://example.com"])
    }
    func testEmptyArgumentsInTheMiddleAreKept() {
        XCTAssertEqual(ProcessArguments.parse(buffer(argc: 4, path: "/bin/x", ["x", "", "a", ""])), ["x", "", "a"])
    }
    func testCountTooLargeStopsAtEnvironment() {
        let b = buffer(argc: 9, path: "/bin/x", ["x", "a", "PATH=/bin", "SECRET=1"])
        XCTAssertEqual(ProcessArguments.parse(b), ["x", "a"])
    }
    func testRewrittenTitleKeepsOnlyTheTitle() {
        XCTAssertEqual(ProcessArguments.parse(buffer(argc: 3, path: "/opt/nginx", ["nginx: worker process", "AWS_SECRET=1", "x"])), ["nginx: worker process"])
        XCTAssertEqual(ProcessArguments.parse(buffer(argc: 2, path: "/A/My App", ["/A/My App", "-x"])), ["/A/My App", "-x"])
    }
    func testMalformed() {
        XCTAssertNil(ProcessArguments.parse([]))
        XCTAssertNil(ProcessArguments.parse([1, 0, 0, 0]))
        XCTAssertNil(ProcessArguments.parse([1, 0, 0, 0, 65, 66]))
        XCTAssertNil(ProcessArguments.parse([1, 0, 0, 0, 65, 0, 0, 0]))
        XCTAssertNil(ProcessArguments.parse(buffer(argc: 0, path: "/x", ["x"])))
        XCTAssertNil(ProcessArguments.parse(buffer(argc: -5, path: "/x", ["x"])))
        XCTAssertNil(ProcessArguments.parse(buffer(argc: .max, path: "/x", ["x"])))
        let b = buffer(argc: 3, path: "/bin/x", ["x", "ab", "cd"])
        for n in 0..<b.count { XCTAssertLessThan(ProcessArguments.parse(Array(b[..<n]))?.count ?? 0, 3) }
        for _ in 0..<5000 { _ = ProcessArguments.parse((0..<60).map { _ in UInt8.random(in: 0...4) }) }
    }
    func testControlCharactersBecomeVisible() {
        XCTAssertEqual(Untrusted.clean("a\u{202E}b\u{1B}c\nd"), "a\u{FFFD}b\u{FFFD}c d")
        XCTAssertEqual(ProcessArguments.line(["a", "b c", "it's", ""]), "a 'b c' 'it'\\''s' ''")
    }
}

final class SecretTests: XCTestCase {
    /// The word HIDDEN must never survive; the rest must.
    func check(_ args: [String], keeps: [String] = [], file: StaticString = #filePath, line: UInt = #line) {
        let out = ProcessArguments.line(Secrets.masked(args))
        XCTAssertFalse(out.contains("HIDDEN"), out, file: file, line: line)
        for k in keeps { XCTAssertTrue(out.contains(k), "\(k) missing in \(out)", file: file, line: line) }
    }
    func testFlagsAndAssignments() {
        check(["x", "--password", "HIDDEN", "--out", "file.txt"], keeps: ["--password", "file.txt"])
        check(["x", "--password=HIDDEN"], keeps: ["--password="])
        check(["x", "--api-key", "-HIDDEN"])
        check(["x", "--apiKey=HIDDEN", "DB_PASSWORD=HIDDEN", "AWS_SECRET_ACCESS_KEY=HIDDEN", "--authkey", "HIDDEN"])
        check(["x", "-token", "HIDDEN", "ok"], keeps: ["ok"])
    }
    func testHeadersAndURLs() {
        check(["curl", "-H", "Authorization: Bearer HIDDEN", "-H", "X-Api-Key: HIDDEN", "-H", "Accept: text/html"], keeps: ["text/html"])
        check(["curl", "https://sam:HIDDEN@example.com/a", "https://example.com/?q=1&access_token=HIDDEN&z=2"], keeps: ["sam", "example.com/a", "q=1", "z=2"])
        check(["curl", "-u", "sam:HIDDEN", "https://example.com"], keeps: ["sam:", "https://example.com"])
        check(["curl", "-usam:HIDDEN", "-d", "{\"password\": \"HIDDEN\", \"n\": 1}"], keeps: ["n"])
        check(["git", "clone", "https://ghp_HIDDENabcdefgh@github.com/a/b"], keeps: ["github.com/a/b"])
    }
    func testProgramsWithShortFlags() {
        check(["mysql", "-uroot", "-pHIDDEN", "db"], keeps: ["db"])
        check(["/usr/bin/sshpass", "-p", "HIDDEN", "ssh", "host"], keeps: ["ssh host"])
        check(["redis-cli", "-a", "HIDDEN", "ping"], keeps: ["ping"])
    }
    func testInsideShellStrings() {
        check(["sh", "-c", "TOKEN=HIDDEN run --password HIDDEN --name ok; curl -H 'Authorization: Basic HIDDEN' https://example.com"], keeps: ["run", "ok", "https://example.com"])
    }
    func testKeyLikeStrings() {
        for s in ["sk-ant-abc123def456ghi789", "AKIAIOSFODNN7EXAMPLE", "eyJhbGciOi.eyJzdWIiOi.abc", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
                  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "xoxb-1234-abcdef"] {
            XCTAssertFalse(ProcessArguments.line(Secrets.masked(["x", s])).contains(s), s)
            XCTAssertFalse(ProcessArguments.line(Secrets.masked(["x", "--data=" + s])).contains(s), s)
        }
    }
    func testOrdinaryCommandsAreUntouched() {
        for a in [["python3", "/Users/sam/Projects/Backup2026Final/run_everything.py", "--verbose"], ["node", "server.js", "--port", "8080"],
                  ["git", "commit", "--author", "Sam"], ["x", "--monkey", "banana", "--keyboard=us"], ["x", "src/components/Button.tsx"],
                  ["ssh", "-p", "22", "git@github.com"]] { XCTAssertEqual(Secrets.masked(a), a) }
    }
    func testHostileLengthIsQuick() {
        let start = Date()
        for s in [String(repeating: "eyJ-", count: 2000), String(repeating: "a", count: 8000), String(repeating: "://a:", count: 1600), String(repeating: "key-", count: 2000)] {
            _ = Secrets.masked(["x", s])
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
    }
}

final class InterpreterTests: XCTestCase {
    func s(_ line: String, cwd: String? = "/w") -> ScriptRef? {
        let a = line.split(separator: " ").map(String.init)
        return Interpreter.script(program: a[0], args: a, cwd: cwd)
    }
    func testScripts() {
        XCTAssertEqual(s("python3 backup.py --x"), .file("/w/backup.py"))
        XCTAssertEqual(s("python3.14 -u -W ignore ../a/b.py"), .file("/a/b.py"))
        XCTAssertEqual(s("Python /abs/x.py"), .file("/abs/x.py"))
        XCTAssertEqual(s("python3 x.py", cwd: nil), .file("x.py"))
        XCTAssertEqual(s("node --inspect -r dotenv/config server.js"), .file("/w/server.js"))
        XCTAssertEqual(s("bash -o pipefail run.sh -c"), .file("/w/run.sh"))
        XCTAssertEqual(s("ruby -I lib app.rb"), .file("/w/app.rb"))
        XCTAssertEqual(s("perl -w -- t.pl"), .file("/w/t.pl"))
        XCTAssertEqual(s("java -Xmx1g -cp a:b -jar app.jar -c"), .file("/w/app.jar"))
        XCTAssertEqual(s("deno run -A main.ts"), .file("/w/main.ts"))
    }
    func testNotFiles() {
        XCTAssertEqual(s("python3 -m http.server 80"), .module("http.server"))
        XCTAssertEqual(s("python3 -c print(1)"), .inline)
        XCTAssertEqual(s("python3 -uc print(1)"), .inline)
        XCTAssertEqual(s("zsh -lc ls"), .inline)
        XCTAssertEqual(s("java -cp a com.example.Main"), .module("com.example.Main"))
        for l in ["python3", "zsh -l", "python3 -", "python3 -W", "java -jar", "curl x.py", "pythonista x.py", "shasum a"] { XCTAssertNil(s(l), l) }
    }
}

private final class FakeProcesses: ProcessSource {
    struct P { var start: Int; var parent: Int32; var uid: UInt32 = 501; var path: String; var args: [String] }
    var all: [Int32: P] = [:]
    var ownUser: UInt32 { 501 }
    func basics(_ pid: Int32) -> ProcessBasics? {
        all[pid].map { ProcessBasics(key: ProcessKey(pid: pid, startSeconds: $0.start, startMicros: 0), parent: $0.parent, uid: $0.uid, shortName: ($0.path as NSString).lastPathComponent) }
    }
    func path(_ pid: Int32) -> String? { all[pid]?.path }
    func arguments(_ pid: Int32) -> [String]? { all[pid]?.args }
    func workingDirectory(_ pid: Int32) -> String? { "/w" }
    func userName(_ uid: UInt32) -> String { uid == 0 ? "root" : "sam" }
}

final class InspectorTests: XCTestCase {
    private func tree() -> FakeProcesses {
        let f = FakeProcesses()
        f.all = [1: .init(start: 0, parent: 0, uid: 0, path: "/sbin/launchd", args: []),
                 20: .init(start: 5, parent: 1, path: "/bin/zsh", args: ["-zsh"]),
                 30: .init(start: 9, parent: 20, path: "/usr/bin/python3", args: ["python3", "backup.py"])]
        return f
    }
    func testChainAndScript() {
        var i = ProcessInspector(source: tree())
        let d = i.details(30, expected: "python3")
        XCTAssertEqual(d?.chain.map(\.name), ["launchd", "zsh", "python3 backup.py"])
        XCTAssertEqual(d?.script, .file("/w/backup.py"))
        XCTAssertEqual(d?.summary, "python3 · backup.py")
    }
    func testOtherUsersAreMarkedRestricted() {
        let f = tree()
        f.all[40] = .init(start: 9, parent: 1, uid: 0, path: "/usr/libexec/d", args: ["d", "--password", "x"])
        var i = ProcessInspector(source: f)
        let d = i.details(40)
        XCTAssertEqual(d?.restricted, true)
        XCTAssertEqual(d?.user, "root")
        XCTAssertNil(d?.arguments)
        XCTAssertNil(d?.workingDirectory)
    }
    func testDetailsSurviveExitAndReuseNeverMixes() {
        let f = tree()
        var i = ProcessInspector(source: f)
        XCTAssertNotNil(i.details(30, expected: "python3"))
        f.all[30] = nil
        XCTAssertEqual(i.details(30, expected: "python3")?.summary, "python3 · backup.py", "kept after exit")
        XCTAssertNil(i.details(30, expected: "curl"))
        f.all[30] = .init(start: 99, parent: 20, path: "/usr/bin/curl", args: ["curl", "https://example.com"])
        XCTAssertEqual(i.details(30, expected: "python3")?.summary, "python3 · backup.py", "a late row for the old process")
        XCTAssertEqual(i.details(30, expected: "curl")?.summary, "curl · https://example.com")
        XCTAssertNil(i.details(30, expected: "ssh"))
        f.all[30] = .init(start: 200, parent: 20, path: "/usr/bin/python3", args: ["python3", "other.py"])
        XCTAssertEqual(i.details(30, expected: "python3")?.summary, "python3 · other.py", "same name, same ID, new start")
    }
    func testExecIsNoticed() {
        let f = tree()
        var i = ProcessInspector(source: f)
        _ = i.details(20)
        f.all[20] = .init(start: 5, parent: 1, path: "/usr/bin/curl", args: ["curl", "a.example"])
        XCTAssertEqual(i.details(20)?.summary, "curl · a.example")
    }
    func testBadParentsEnd() {
        let f = tree()
        f.all[20]!.parent = 30 // loop
        f.all[20]!.start = 9
        f.all[50] = .init(start: 1, parent: 30, path: "/bin/x", args: ["x"]) // parent is newer: reused ID
        var i = ProcessInspector(source: f)
        XCTAssertNotNil(i.details(30))
        XCTAssertEqual(i.details(50)?.chain.map(\.name), ["x"])
    }
    func testLabels() {
        XCTAssertEqual(LaunchdLabels.parse("PID\tStatus\tLabel\n-\t0\tcom.a.b\n77\t0\tcom.c.d\n  88  -  com.e.f\n9 = x\n"), [77: "com.c.d", 88: "com.e.f"])
    }
    func testThisProcessForReal() throws {
        var i = ProcessInspector()
        let d = try XCTUnwrap(i.details(getpid()))
        XCTAssertEqual(d.arguments?.first, CommandLine.arguments.first)
        XCTAssertEqual(d.workingDirectory, FileManager.default.currentDirectoryPath)
        XCTAssertEqual(i.details(1)?.restricted, true)
        let f = FileManager.default.temporaryDirectory.appendingPathComponent("open-\(UUID()).txt")
        try "x".write(to: f, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: f) }
        let h = try FileHandle(forWritingTo: f)
        defer { try? h.close() }
        guard case .files(let files) = Processes.openFiles(d.key) else { return XCTFail() }
        XCTAssertEqual(files.first { $0.path.hasSuffix(f.lastPathComponent) }?.writable, true)
        XCTAssertEqual(Processes.openFiles(ProcessKey(pid: getpid(), startSeconds: 1, startMicros: 0)), .exited)
    }
}
