// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import WhereboundCore

/// Counts likely purposes without printing any app, name or address.
func runCounts(seconds: Double) -> Never {
    let collector = Collector()
    if FileManager.default.fileExists(atPath: Paths.owners.path) { collector.setOwners(ASNTable(file: Paths.owners)) }
    var last = Snapshot()
    collector.onUpdate = { last = $0 }
    collector.start()
    DispatchQueue.main.asyncAfter(deadline: .now() + seconds) {
        let s = collector.queue.sync { last }
        collector.stop()
        let all = s.live + s.history, outside = all.filter { !$0.isLocal }
        print("connections \(all.count), outside this network \(outside.count), dropped packets \(s.droppedPackets)")
        for p in Purpose.allCases {
            let of = outside.filter { $0.assessment.purpose == p }
            if !of.isEmpty { print("  \(p.title): \(of.count)  high \(of.filter { $0.assessment.confidence == .high }.count) medium \(of.filter { $0.assessment.confidence == .medium }.count) low \(of.filter { $0.assessment.confidence == .low }.count)") }
        }
        print("named: tls \(outside.filter { $0.name.source == .tls }.count) dns \(outside.filter { $0.name.source == .dns }.count) reverse \(outside.filter { $0.name.source == .reverseDNS }.count) owner only \(outside.filter { $0.name.source == .owner }.count)")
        print("LuLu: \(LuLuStatus.read().engineStatus(for: Paths.support.appendingPathComponent("blocked.txt")))")
        print("worth a look: \(all.filter(\.assessment.worthALook).count) connections, \(Set(all.filter(\.assessment.worthALook).map { ExpectedItem($0).id }).count) distinct")
        print("seen: tls \(all.filter { $0.tls != nil }.count) quic \(all.filter { $0.wire == .quic }.count) http \(all.filter { $0.wire == .http }.count) ssh \(all.filter { $0.wire == .ssh }.count) mail \(all.filter { $0.wire == .mail }.count); signer known \(all.filter { $0.signing != nil }.count); command known \(all.filter { $0.process?.arguments != nil }.count)")
        exit(0)
    }
    dispatchMain()
}

/// Sends one made-up connection to a local model, to check Explain end to end.
func runExplainSample() -> Never {
    Task {
        do {
            let o = Ollama(), models = try await o.models()
            guard let m = Ollama.suggested(models), let c = Sample.live.first(where: { $0.id == Sample.odd }) else { throw Ollama.Failure.noModels }
            print("local models: \(models.map(\.name).joined(separator: ", "))\nusing: \(m.name)\nsent:\n\(ConnectionSummary(c).prompt)")
            let start = Date()
            print("answer:\n\(try await o.explain(ConnectionSummary(c), model: m))\nseconds: \(Int(Date().timeIntervalSince(start)))")
            exit(0)
        } catch { print("failed: \(error.localizedDescription)"); exit(1) }
    }
    dispatchMain()
}

/// Prints connections as they are seen. `--match text` limits output to one app or name.
/// `--details` adds the masked command, script, folder and launch chain. Blocks nothing and writes no files.
func runCLI(seconds: Double, match: String?, details: Bool) -> Never {
    let collector = Collector()
    if FileManager.default.fileExists(atPath: Paths.owners.path) { collector.setOwners(ASNTable(file: Paths.owners)) }
    var printed = Set<String>()
    collector.onUpdate = { s in
        if printed.isEmpty {
            print("watching: \(s.captureInterfaces.joined(separator: " "))\(s.captureError.map { "  capture off: \($0)" } ?? "")")
            printed.insert("")
        }
        for c in s.live + s.history {
            let line = "\(c.app.name) -> \(c.name.name) [\(c.name.source.label)] \(c.key.remote.ip) \(c.key.proto.rawValue)/\(c.key.remote.port)"
            if let match, !line.localizedCaseInsensitiveContains(match) { continue }
            guard printed.insert(line).inserted else { continue }
            print(line)
            if details {
                guard let p = c.process else { print("   ended before it could be read"); continue }
                print("   command: \(p.command(revealed: false) ?? (p.restricted ? "macOS only shows this to administrators" : "not available"))")
                if case .file(let f) = p.script { print("   script:  \(f)") }
                print("   folder:  \(p.workingDirectory ?? "-")\n   program: \(p.path ?? "-")\n   chain:   \(p.chain.map(\.name).joined(separator: " > "))\n   user:    \(p.user) pid \(p.key.pid)")
            }
        }
        fflush(stdout)
    }
    collector.start()
    DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { collector.stop(); exit(0) }
    dispatchMain()
}
