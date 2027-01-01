// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

public enum Proto: String, Sendable { case tcp = "TCP", udp = "UDP" }

public struct Endpoint: Hashable, Sendable {
    public let ip: IPAddress
    public let port: UInt16
    public init(ip: IPAddress, port: UInt16) { self.ip = ip; self.port = port }
}

/// Protocol plus both ends. Identifies a flow in nettop and in captured packets alike.
public struct FlowKey: Hashable, Sendable {
    public let proto: Proto
    public let local: Endpoint
    public let remote: Endpoint
    public init(proto: Proto, local: Endpoint, remote: Endpoint) {
        self.proto = proto; self.local = local; self.remote = remote
    }
}

public struct NettopFlow: Equatable, Sendable {
    public let pid: Int32
    public let process: String
    public let key: FlowKey
    public let interface: String
    public let state: String
    public let bytesIn: UInt64
    public let bytesOut: UInt64
}

public struct NettopSample: Sendable {
    public var flows: [NettopFlow] = []
    public var pids: Set<Int32> = []
    /// TCP ports something on this Mac listens on. Used to tell incoming from outgoing.
    public var listening: Set<UInt16> = []
}

/// Parses `nettop -L 0 -n -x -J interface,state,bytes_in,bytes_out`, fed line by line.
/// Column positions come from the header. Values are read from the right, so a comma
/// inside a process name does no harm.
public struct NettopParser {
    private var columns: [String] = []
    private var process: (name: String, pid: Int32)?
    private var sample = NettopSample()
    private var hasRows = false
    public init() {}

    /// Returns the finished sample when this line starts a new one.
    public mutating func feed(_ rawLine: some StringProtocol) -> NettopSample? {
        let line = rawLine.trimmingCharacters(in: .controlCharacters)
        guard !line.isEmpty else { return nil }
        let fields = line.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
        if fields.contains("bytes_in"), fields.contains("bytes_out") {
            let done = flush()
            columns = Array(fields.dropFirst())
            return done
        }
        guard !columns.isEmpty, fields.count > columns.count else { return nil }
        let values = fields.suffix(columns.count).map { $0 }
        let label = fields.dropLast(columns.count).joined(separator: ",")
        let value = { [columns] (name: String) in columns.firstIndex(of: name).map { values[$0] } ?? "" }
        hasRows = true

        if label.hasPrefix("tcp") || label.hasPrefix("udp"), label.contains("<->") {
            guard let owner = process else { return nil }
            parseFlow(label, owner: owner, value: value)
        } else if let dot = label.lastIndex(of: "."), let pid = Int32(label[label.index(after: dot)...]) {
            process = (String(label[..<dot]), pid)
            sample.pids.insert(pid)
        } else {
            process = nil // Unknown row: never credit its flows to the previous app.
        }
        return nil
    }

    /// Ends the current sample, for use when nettop has gone quiet.
    public mutating func flush() -> NettopSample? {
        defer { sample = NettopSample(); process = nil; hasRows = false }
        return hasRows ? sample : nil
    }

    private mutating func parseFlow(_ label: String, owner: (name: String, pid: Int32), value: (String) -> String) {
        guard let space = label.firstIndex(of: " "), let arrow = label.range(of: "<->") else { return }
        let proto: Proto = label.hasPrefix("tcp") ? .tcp : .udp
        let v6 = label[..<space].hasSuffix("6")
        let localText = label[label.index(after: space)..<arrow.lowerBound]
        let remoteText = label[arrow.upperBound...]
        if proto == .tcp, value("state") == "Listen" || remoteText.hasPrefix("*") {
            if let p = Self.split(localText, v6: v6).flatMap({ UInt16($0.1) }) { sample.listening.insert(p) }
            return
        }
        guard let local = Self.endpoint(localText, v6: v6), let remote = Self.endpoint(remoteText, v6: v6) else { return }
        sample.flows.append(NettopFlow(
            pid: owner.pid, process: owner.name, key: FlowKey(proto: proto, local: local, remote: remote),
            interface: value("interface"), state: value("state"),
            bytesIn: UInt64(value("bytes_in")) ?? 0, bytesOut: UInt64(value("bytes_out")) ?? 0))
    }

    /// IPv4 is "addr:port"; IPv6 is "addr%scope.port".
    private static func split(_ s: Substring, v6: Bool) -> (Substring, Substring)? {
        guard let i = s.lastIndex(of: v6 ? "." : ":") else { return nil }
        return (s[..<i], s[s.index(after: i)...])
    }

    private static func endpoint(_ s: Substring, v6: Bool) -> Endpoint? {
        guard let (a, p) = split(s, v6: v6), let ip = IPAddress(a), let port = UInt16(p), port != 0 else { return nil }
        return Endpoint(ip: ip, port: port)
    }
}
