// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import CSystem
import Foundation

public struct Connection: Identifiable, Equatable, Sendable {
    public struct ID: Hashable, Sendable { public let pid: Int32; public let key: FlowKey; public let started: Double }
    public var id: ID { ID(pid: pid, key: key, started: firstSeen) }
    public let pid: Int32
    public let key: FlowKey
    public let app: AppIdentity
    /// What runs behind it. Nil when the process ended before it could be read.
    public var process: ProcessDetails?
    public var tls: HelloInfo?
    public var http: HTTPInfo?
    public var wire: Wire?
    public var clearLogin = false
    public var signing: Signing?
    public var signature: Signature?
    /// Set when the program is signed by someone else than before.
    public var signerChange: String?
    public var assessment = Assessment()
    public var name: ResolvedName
    public var otherNames: [String]
    public var owner: String?
    public var interface: String
    /// Nil when the connection was too short for macOS to report its traffic.
    public var bytesIn: UInt64?
    public var bytesOut: UInt64?
    public let firstSeen: Double
    public var lastSeen: Double
    public var ended: Bool
    public let isLocal: Bool

    public init(pid: Int32, key: FlowKey, app: AppIdentity, process: ProcessDetails? = nil, name: ResolvedName, otherNames: [String] = [], owner: String? = nil,
                interface: String = "", bytesIn: UInt64?, bytesOut: UInt64?, firstSeen: Double, lastSeen: Double, ended: Bool = false, isLocal: Bool? = nil) {
        self.pid = pid; self.key = key; self.app = app; self.process = process; self.name = name; self.otherNames = otherNames; self.owner = owner
        self.interface = interface; self.bytesIn = bytesIn; self.bytesOut = bytesOut
        self.firstSeen = firstSeen; self.lastSeen = lastSeen; self.ended = ended
        self.isLocal = isLocal ?? !key.remote.ip.isPublic
    }
}

public struct Snapshot: Sendable {
    public var live: [Connection] = []
    public var history: [Connection] = []
    public var captureInterfaces: [String] = []
    public var captureError: String?
    public var collectorProblem: String?
    public var ownerRows = 0
    public var droppedPackets = 0
    public init() {}
}

/// Joins nettop's connections with the names seen on the wire. Everything here
/// runs on `queue`; results leave as value-type snapshots.
public final class Collector: @unchecked Sendable {
    public let queue = DispatchQueue(label: "wherebound.collector", qos: .utility)
    /// Off in tests, which must not touch the network.
    var reverseLookups = true
    private let reverseQueue = DispatchQueue(label: "wherebound.reverse", qos: .background)
    private var nettop: NettopRunner?
    private var capture: Capture?
    private var timer: DispatchSourceTimer?

    private struct Track {
        var c: Connection; var tls: String?; var frozen: Bool
        /// It began while names were being read, so a missing name means something.
        var watched = false
        var bursts: [Double] = []
        var facts: Facts?
    }
    private struct TrackKey: Hashable { let pid: Int32; let key: FlowKey }
    private struct Hello { let info: HelloInfo; var name: String? { info.name }; let at: Double; var owner: ProcessDetails?; var matched: Bool }

    private var live: [TrackKey: Track] = [:]
    private var history: [Connection] = []
    private var names = NameStore()
    private var hellos: [FlowKey: Hello] = [:]
    private var inspector: ProcessInspector
    private var apps: [String: AppIdentity] = [:]
    private var table: ASNTable?
    private struct Seen { var wire: Wire?; var http: HTTPInfo?; var clearLogin = false; var at: Double }
    private var wires: [FlowKey: Seen] = [:]
    private var starts: [String: [Double]] = [:]
    private struct Signed { var signature: Signature?; var change: String?; var modified: Double; var checked: Double }
    private var signers: [String: Signed] = [:]
    /// Set before `start`.
    public var ledger: SignerLedger?
    private let signQueue = DispatchQueue(label: "wherebound.signing", qos: .background)
    private var samples = 0
    private var problem: String?
    private var reverseAsked: [IPAddress: Double] = [:]
    private var reversePending = 0
    private var lookups: [Double] = []
    private let maxHistory = 2000
    private var justEnded: [Connection] = []
    private func close(_ c: Connection) { history.append(c); justEnded.append(c) }

    /// Called on `queue` after every sample.
    public var onUpdate: ((Snapshot) -> Void)?
    /// Called on `queue` after every sample with what is open and what just closed.
    public var onChange: ((_ live: [Connection], _ ended: [Connection], _ now: Double) -> Void)?
    /// Called on `queue` for each DNS answer, so a blocked name's new addresses can be added.
    public var onDNS: ((_ name: String, _ ips: [IPAddress], _ names: (IPAddress) -> [String]) -> Void)?

    public init() { inspector = ProcessInspector() }
    init(source: ProcessSource) { inspector = ProcessInspector(source: source) }

    public func start() {
        capture = Capture { [weak self] event, now in self?.queue.async { self?.handle(event, now) } }
        nettop = NettopRunner(
            onSample: { [weak self] s in self?.queue.async { self?.handle(s, now: Date().timeIntervalSince1970) } },
            onProblem: { [weak self] p in self?.queue.async { self?.problem = p } })
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: 10, leeway: .seconds(1))
        t.setEventHandler { [weak self] in self?.capture?.refresh() }
        t.resume()
        timer = t
        nettop?.start()
    }

    public func stop() {
        timer?.cancel()
        nettop?.stop()
        capture?.stop()
    }

    public func setOwners(_ t: ASNTable?) { queue.async { self.table = t } }

    /// Names on, and addresses behind, a destination.
    public func related(name: String?, ip: IPAddress) -> (addresses: Set<IPAddress>, otherNames: [String]) {
        queue.sync {
            var ips: Set<IPAddress> = [ip]
            if let name { ips.formUnion(names.addresses(for: name)) }
            let others = Set(ips.flatMap { names.names(for: $0) }).subtracting(name.map { [$0] } ?? [])
            return (ips, others.sorted())
        }
    }

    func handle(_ event: CaptureEvent, _ now: Double) {
        switch event {
        case .dns(let name, let ips):
            ips.forEach { names.add(name: name, ip: $0, now: now) }
            onDNS?(name, ips) { [names] in names.names(for: $0) }
        case .wire(let key, let e): note(e, key, now)
        case .hello(let key, let info):
            let name = info.name
            // Some traffic crosses two watched interfaces; the first sighting wins.
            guard hellos[key] == nil || now - hellos[key]!.at > 30 else { return }
            if let name { names.add(name: name, ip: key.remote.ip, now: now) }
            var hello = Hello(info: info, at: now, owner: nil, matched: live.keys.contains { $0.key == key })
            // Too new for nettop: ask the system who holds the socket before it closes.
            lookups.removeAll { now - $0 > 1 }
            if !hello.matched, lookups.count < 8 {
                lookups.append(now)
                if let pid = Processes.owner(of: key) { hello.owner = inspector.details(pid) }
            }
            if hellos.count < 4096 { hellos[key] = hello }
        }
    }

    private func identity(_ path: String?, fallback: String) -> AppIdentity {
        guard let path else { return Processes.identity(path: nil, fallback: fallback) }
        if let known = apps[path] { return known }
        if apps.count > 2000 { apps.removeAll() }
        let id = Processes.identity(path: path, fallback: fallback)
        apps[path] = id
        return id
    }

    /// Process details are read once, when a connection first appears, and stay with it.
    private func newTrack(_ f: NettopFlow, now: Double) -> Track {
        let owner = inspector.details(f.pid, expected: f.process) ?? hellos[f.key]?.owner
        var t = Track(c: Connection(pid: f.pid, key: f.key, app: identity(owner?.path, fallback: f.process), process: owner,
                                   name: ResolvedName(name: f.key.remote.ip.description, source: .none),
                                   interface: f.interface, bytesIn: 0, bytesOut: 0, firstSeen: now, lastSeen: now),
                     tls: nil, frozen: false)
        t.watched = samples > 2 && capture?.interfaces.isEmpty == false
        let place = Self.place(t.c)
        if starts.count >= 1024 { starts.removeAll() }
        if samples > 1 { starts[place] = (starts[place] ?? []).suffix(23) + [now] }
        return t
    }

    private static func place(_ c: Connection) -> String { "\(c.app.executablePath ?? c.app.name)|\(c.key.remote.ip)|\(c.key.remote.port)" }

    /// Gathers the facts and asks the rules again only when one of them changed.
    private func assess(_ t: inout Track, now: Double) {
        if let w = wires[t.c.key] {
            t.c.http = w.http; t.c.clearLogin = w.clearLogin; t.c.wire = w.wire
            wires[t.c.key]!.at = now
        }
        if let h = hellos[t.c.key] { t.c.tls = h.info }
        if t.c.tls != nil { t.c.wire = .tls }
        if let path = t.c.process?.path ?? t.c.app.executablePath {
            let s = signer(path, app: t.c.app.name, now: now)
            t.c.signature = s?.signature; t.c.signing = s?.signature?.signing; t.c.signerChange = s?.change
        }
        let f = Self.facts(t.c, watched: t.watched, quietFor: now - t.c.firstSeen,
                           checkIn: CheckIns.interval(t.bursts) ?? CheckIns.interval(starts[Self.place(t.c)] ?? []))
        guard f != t.facts else { return }
        t.facts = f
        t.c.assessment = PurposeEngine.standard.assess(f)
    }

    public static func facts(_ c: Connection, watched: Bool, quietFor: Double, checkIn: Double?) -> Facts {
        var f = Facts(ip: c.key.remote.ip, port: c.key.remote.port)
        f.app = c.app.name
        f.programPath = c.process?.path ?? c.app.executablePath
        f.program = f.programPath.map { ($0 as NSString).lastPathComponent } ?? c.app.name
        if case .file(let s) = c.process?.script { f.script = s }
        f.isInterpreter = Interpreter.isInterpreter(f.program)
        // Names of the program, script and plain words only: "backup.py" gives "backup".
        let words = (c.process?.maskedArguments ?? []).prefix(12).map { (($0 as NSString).lastPathComponent as NSString).deletingPathExtension }
        f.commandWords = Set(words.flatMap { w in [w] + w.split(whereSeparator: { "-_ .".contains($0) }).map(String.init) }.map { $0.lowercased() })
        f.signerChange = c.signerChange
        f.signing = c.signing; f.destination = c.name.name; f.nameSource = c.name.source
        f.proto = c.key.proto; f.wire = c.wire; f.tls = c.tls; f.http = c.http; f.clearLogin = c.clearLogin
        f.bigUploadMB = Facts.bigUpload(sent: c.bytesOut, received: c.bytesIn)
        f.checkInSeconds = checkIn.map { Int($0.rounded()) }
        // QUIC hides its name from us, and a fresh connection may still get one.
        f.nameMissing = watched && quietFor > 10 && c.key.proto == .tcp && c.name.source < .dns
        return f
    }

    /// Read away from this queue, and again only when the program file changed.
    private func signer(_ path: String, app: String, now: Double) -> Signed? {
        if let known = signers[path] {
            guard now - known.checked > 300 else { return known }
            signers[path]!.checked = now
            let m = Self.modified(path)
            guard m != known.modified, m != 0 else { return known }
        }
        if signers.count > 2000 { signers.removeAll() }
        let old = signers[path]
        signers[path] = Signed(signature: old?.signature, change: old?.change, modified: Self.modified(path), checked: now)
        guard reverseLookups else { return nil } // tests stay off the real system
        signQueue.async { [weak self] in
            guard let self, let s = Signature.read(path) else { return }
            let change = self.ledger?.check(path, app: app, s)
            self.queue.async { self.signers[path]?.signature = s; self.signers[path]?.change = change }
        }
        return signers[path]
    }

    private static func modified(_ path: String) -> Double { var s = stat(); return stat(path, &s) == 0 ? Double(s.st_mtimespec.tv_sec) : 0 }

    /// The user looked at the new signer and is fine with it.
    public func acceptSigner(_ path: String) { queue.async { self.ledger?.accept(path); self.signers[path]?.change = nil } }

    /// Keeps what an unencrypted packet revealed. Bounded, in memory only.
    private func note(_ e: WireEvent, _ key: FlowKey, _ now: Double) {
        if wires.count >= 4096 { wires = wires.filter { now - $0.value.at < 120 } }
        if wires.count >= 4096 { wires.removeAll() }
        // Greetings and answers come from the other side.
        var mine = key
        let flipped = FlowKey(proto: key.proto, local: key.remote, remote: key.local)
        switch e {
        case .response: mine = flipped
        case .ssh, .mail: if live.keys.contains(where: { $0.key == flipped }) || key.local.port < 1024 { mine = flipped }
        default: break
        }
        var s = wires[mine] ?? Seen(at: now)
        s.at = now
        switch e {
        case .request(let h):
            s.wire = .http
            if let old = s.http { s.http!.sendsLogin = old.sendsLogin || h.sendsLogin } else { s.http = h }
        case .response(let type):
            s.wire = .http
            s.http = s.http ?? HTTPInfo()
            if s.http!.contentType == nil { s.http!.contentType = type }
        case .ssh: s.wire = .ssh
        case .mail: s.wire = .mail
        case .quic: s.wire = .quic
        case .clearLogin: s.clearLogin = true
        }
        wires[mine] = s
    }

    func handle(_ sample: NettopSample, now: Double) {
        samples += 1
        var seen = Set<TrackKey>()
        for f in sample.flows {
            // A local port that something listens on means the other side called us.
            if f.key.proto == .tcp, sample.listening.contains(f.key.local.port) { continue }
            let key = TrackKey(pid: f.pid, key: f.key)
            seen.insert(key)
            var t = live[key] ?? newTrack(f, now: now)
            if let h = hellos[f.key] { t.tls = h.name; hellos[f.key]!.matched = true }
            // Sending again after a quiet spell counts as one burst of activity.
            if let old = t.c.bytesOut, f.bytesOut > old, now - (t.bursts.last ?? 0) > 6 { t.bursts = t.bursts.suffix(23) + [now] }
            t.c.bytesIn = f.bytesIn; t.c.bytesOut = f.bytesOut; t.c.lastSeen = now
            name(&t)
            assess(&t, now: now)
            live[key] = t
        }
        for (key, track) in live where !seen.contains(key) {
            var c = track.c
            c.ended = true
            close(c)
            live[key] = nil
        }
        addShortLived(now: now)
        if history.count > maxHistory { history.removeFirst(history.count - maxHistory) }
        askReverse(now: now)
        onChange?(live.values.map(\.c), justEnded, now)
        justEnded.removeAll()
        publish()
    }

    /// Sets the best name. A DNS name, once chosen, stays: a later lookup of another
    /// site on the same address must not rename an open connection.
    private func name(_ t: inout Track) {
        let ip = t.c.key.remote.ip
        if t.c.owner == nil, ip.isPublic { t.c.owner = table?.owner(of: ip).map(ASNTable.friendly) }
        if !t.frozen || t.tls != nil && t.c.name.source != .tls {
            t.c.name = names.best(for: ip, started: t.c.firstSeen, tls: t.tls, owner: t.c.owner)
            t.frozen = t.c.name.source >= .dns
        }
        t.c.otherNames = names.names(for: ip).filter { $0 != t.c.name.name }
    }

    /// Connections that opened and closed between two nettop samples.
    private func addShortLived(now: Double) {
        for (key, h) in hellos where now - h.at > 5 {
            if !h.matched {
                var t = Track(c: Connection(
                    pid: h.owner?.key.pid ?? -1, key: key,
                    app: h.owner.map { identity($0.path, fallback: "pid \($0.key.pid)") } ?? AppIdentity(name: "Unknown (closed too fast to identify)", bundlePath: nil, executablePath: nil),
                    process: h.owner,
                    name: ResolvedName(name: "", source: .none), bytesIn: nil, bytesOut: nil,
                    firstSeen: h.at, lastSeen: h.at, ended: true), tls: h.name, frozen: false)
                t.c.tls = h.info
                name(&t)
                assess(&t, now: now)
                close(t.c)
                hellos[key]!.matched = true
            }
            if now - h.at > 60 { hellos[key] = nil }
        }
    }

    /// Reverse lookups: public addresses without a better name, one at a time, at most two a second.
    private func askReverse(now: Double) {
        guard reverseLookups else { return }
        if reverseAsked.count > 20_000 { reverseAsked.removeAll() }
        for t in live.values where t.c.name.source < .reverseDNS && now - t.c.firstSeen > 3 && reversePending < 8 {
            let ip = t.c.key.remote.ip
            guard ip.isPublic, reverseAsked[ip] == nil else { continue }
            reverseAsked[ip] = now
            reversePending += 1
            reverseQueue.async { [weak self] in
                let found = Self.reverse(ip)
                Thread.sleep(forTimeInterval: 0.5)
                self?.queue.async {
                    self?.reversePending -= 1
                    if let found { self?.names.addReverse(name: found, ip: ip) }
                }
            }
        }
    }

    private static func reverse(_ ip: IPAddress) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        var bytes = ip.bytes
        var rc: Int32
        if ip.isV6 {
            var sa = sockaddr_in6()
            sa.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size); sa.sin6_family = sa_family_t(AF_INET6)
            memcpy(&sa.sin6_addr, &bytes, 16)
            rc = withUnsafePointer(to: &sa) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in6>.size), &host, socklen_t(host.count), nil, 0, NI_NAMEREQD) } }
        } else {
            var sa = sockaddr_in()
            sa.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); sa.sin_family = sa_family_t(AF_INET)
            memcpy(&sa.sin_addr, &bytes, 4)
            rc = withUnsafePointer(to: &sa) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size), &host, socklen_t(host.count), nil, 0, NI_NAMEREQD) } }
        }
        guard rc == 0 else { return nil }
        return Hostname.clean(String(cString: host))
    }

    private func publish() {
        guard let onUpdate else { return }
        var s = Snapshot()
        s.live = live.values.map(\.c)
        s.history = history.reversed()
        s.captureInterfaces = capture?.interfaces ?? []
        s.captureError = s.captureInterfaces.isEmpty ? (capture?.lastError ?? "No network interface to watch.") : nil
        s.collectorProblem = problem
        s.ownerRows = table?.count ?? 0
        s.droppedPackets = capture?.dropped ?? 0
        onUpdate(s)
    }
}
