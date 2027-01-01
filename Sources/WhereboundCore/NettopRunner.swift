// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CSystem
import Foundation

/// Runs /usr/bin/nettop without root and hands over one sample at a time.
/// nettop holds back output in a pipe, so it gets a pseudo-terminal, which makes it
/// print each sample at once.
final class NettopRunner {
    private let queue = DispatchQueue(label: "wherebound.nettop")
    private let onSample: (NettopSample) -> Void
    private let onProblem: (String?) -> Void
    private var guardPipe: Pipe?
    private var lastData = Date()
    private var watchdog: DispatchSourceTimer?
    private var source: DispatchSourceRead?
    private var parser = NettopParser()
    private var partial: [UInt8] = []
    private var quiet: DispatchWorkItem?
    private var stopped = false

    init(onSample: @escaping (NettopSample) -> Void, onProblem: @escaping (String?) -> Void) {
        self.onSample = onSample; self.onProblem = onProblem
    }

    func start() { queue.async { self.launch() } }

    func stop() {
        queue.sync {
            stopped = true
            quiet?.cancel()
            end()
        }
    }

    private func launch() {
        guard !stopped else { return }
        var master: Int32 = -1, slave: Int32 = -1
        guard openpty(&master, &slave, nil, nil, nil) == 0 else { return retry("No pseudo-terminal available.") }
        _ = fcntl(master, F_SETFD, FD_CLOEXEC)
        // A small shell guards nettop: it waits on a pipe that only this app holds open.
        // When the app quits, crashes or is killed, the pipe closes and the shell ends
        // nettop. Left alone, nettop would spin at over 100% CPU once its terminal is gone.
        // Its input is the terminal for the same reason.
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", """
            /usr/bin/nettop -L 0 -s 2 -n -x -c -J interface,state,bytes_in,bytes_out <"$0" >"$0" 2>/dev/null &
            read -r _; kill $!
            """, String(cString: ttyname(slave))]
        p.standardInput = pipe
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch {
            close(master); close(slave)
            return retry("nettop could not start: \(error.localizedDescription)")
        }
        guardPipe = pipe
        lastData = Date()
        parser = NettopParser()
        partial = []
        let src = DispatchSource.makeReadSource(fileDescriptor: master, queue: queue)
        src.setEventHandler { [weak self] in self?.readable(master) }
        // The slave stays open so an early read does not fail before nettop has opened it.
        src.setCancelHandler { close(master); close(slave) }
        source = src
        src.resume()
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 5, repeating: 5, leeway: .seconds(1))
        t.setEventHandler { [weak self] in
            guard let self, Date().timeIntervalSince(self.lastData) > 12 else { return }
            self.end()
            self.retry("nettop went silent. Restarting it.")
        }
        t.resume()
        watchdog = t
    }

    private func readable(_ fd: Int32) {
        var buf = [UInt8](repeating: 0, count: 65536)
        let n = read(fd, &buf, buf.count)
        guard n > 0 else {
            end()
            return retry("nettop stopped. Restarting it.")
        }
        lastData = Date()
        partial += buf[0..<n]
        var from = 0
        while let nl = partial[from...].firstIndex(of: 10) {
            if let s = parser.feed(String(decoding: partial[from..<nl], as: UTF8.self)) { deliver(s) }
            from = nl + 1
        }
        partial.removeFirst(from)
        if partial.count > 1 << 16 { partial = [] }
        // A sample arrives in one burst; a short silence means it is complete.
        quiet?.cancel()
        let w = DispatchWorkItem { [weak self] in
            guard let self, let s = self.parser.flush() else { return }
            self.deliver(s)
        }
        quiet = w
        queue.asyncAfter(deadline: .now() + 0.25, execute: w)
    }

    private func end() {
        watchdog?.cancel(); watchdog = nil
        source?.cancel(); source = nil
        try? guardPipe?.fileHandleForWriting.close()
        guardPipe = nil
    }

    private func deliver(_ s: NettopSample) { onProblem(nil); onSample(s) }

    private func retry(_ why: String) {
        guard !stopped else { return }
        onProblem(why)
        queue.asyncAfter(deadline: .now() + 3) { [weak self] in self?.launch() }
    }
}
