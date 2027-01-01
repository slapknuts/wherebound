// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import AppKit
@preconcurrency import WhereboundCore
import SwiftUI

enum Paths {
    /// `--support <folder>` keeps a test run away from the real files.
    static let support = CommandLine.arguments.firstIndex(of: "--support").flatMap { CommandLine.arguments.dropFirst($0 + 1).first }.map { URL(fileURLWithPath: $0) }
        ?? Earlier.dataFolder(in: FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0])
    static let expected = support.appendingPathComponent("expected.json")
    static let history = support.appendingPathComponent("history.sqlite")
    static let signers = support.appendingPathComponent("signers.json")
    static let profiles = support.appendingPathComponent("profiles.json")
    static let sharing = support.appendingPathComponent("sharing")
    static let owners = support.appendingPathComponent("ip2asn-combined.tsv.gz")
}

enum Page: String, CaseIterable, Identifiable {
    case live = "Live", look = "Worth a look", history = "History", blocked = "Blocked", sharing = "Data sharing"
    var id: String { rawValue }
    var icon: String { switch self { case .live: "dot.radiowaves.up.forward"; case .look: "eye"; case .history: "clock"; case .blocked: "hand.raised"; case .sharing: "person.badge.shield.checkmark" } }
}

enum HistoryTab: String, CaseIterable, Identifiable { case session = "Since Wherebound opened", saved = "Saved", report = "Weekly report"; var id: String { rawValue } }

enum Grouping: String, CaseIterable, Identifiable { case app = "App", destination = "Destination"; var id: String { rawValue } }

struct RowGroup: Identifiable {
    let id: String
    let title: String
    let app: AppIdentity?
    let rows: [Connection]
}

struct UndoBlock: Identifiable {
    let id = UUID()
    let target: BlockTarget
    let before: BlockEntry?
    let blocked: Bool
}

struct BlockRequest: Identifiable {
    let id = UUID()
    let target: BlockTarget
    let addresses: Set<IPAddress>
    let otherNames: [String]
    let apps: Set<String>
    let critical: String?
}

@MainActor
final class AppModel: ObservableObject {
    @Published var page: Page = .live
    @Published var grouping: Grouping = .app { didSet { regroup() } }
    @Published var search = "" { didSet { regroup() } }
    @Published var purpose: Purpose? { didSet { regroup() } }
    @Published var hideLocal = true { didSet { regroup() } }
    @Published var paused = false { didSet { if !paused { shown = latest; regroup() } } }
    @Published var selection: Connection.ID?
    @Published var collapsed: Set<String> = []
    @Published private(set) var liveGroups: [RowGroup] = []
    @Published private(set) var historyGroups: [RowGroup] = []
    @Published private(set) var lookGroups: [RowGroup] = []
    @Published private(set) var expected: [ExpectedItem] = []
    private var store = ExpectedStore(file: Paths.expected)
    @Published private(set) var shown = Snapshot()
    @Published private(set) var entries: [BlockEntry] = []
    @Published private(set) var importedCount = 0
    @Published private(set) var status: EngineStatus = .waiting("Checking LuLu…")
    @Published private(set) var lulu = LuLuStatus()
    @Published private(set) var shared: [BlockTarget: [String]] = [:]
    @Published private(set) var stillConnecting: Set<BlockTarget> = []
    @Published var request: BlockRequest?
    @Published var message: String?
    @Published private(set) var downloading = false
    @Published private(set) var ownersLoaded = false

    let listFile: URL
    private let collector: Collector?
    private let engine: ListEngine?
    private var pihole: PiHoleBlocker?
    @Published private(set) var choice: BlockerChoice = .lulu
    @Published var showSetup = false
    @Published private(set) var found: [FoundBlocker] = []
    @Published private(set) var switching = false
    let admin = AdminSession()
    @Published private(set) var adminOn = false
    @Published private(set) var adminBusy = false
    @Published var askAdmin = false
    private var adminDetails: [ProcessKey: ProcessDetails] = [:]
    private var adminAsked: Set<ProcessKey> = []
    private var lastRetry = 0.0
    private let recorder: Recorder?
    private let notifier = Notifier()
    private var loading = false
    @Published var historyTab: HistoryTab = .session
    var savedHistory: Bool { historyTab != .session }
    @Published private(set) var report: PrivacyReport?
    private var profileStore = ProfileStore(file: Paths.profiles)
    @Published private(set) var profiles: [Profile] = []
    @Published private(set) var profile = Profile(id: "default", name: "Default")
    /// A network no profile knows, waiting for the user's choice.
    @Published var networkOffer: String?
    @Published var profileNote: String?
    @Published var showProfiles = false
    private var profileSince = Date.distantPast
    @Published var showAegida = false
    @Published private(set) var aegidaOn = false
    @Published private(set) var aegidaState = "Off"
    private var aegidaSent: Set<String> = []
    private var aegidaNext = 0.0, aegidaRefresh = 0.0, aegidaBusy = false
    @Published private(set) var acceptedSigners: Set<String> = []
    @Published var historyOn = true { didSet { saveRecording() } }
    @Published var historyDays = 30 { didSet { saveRecording() } }
    @Published private(set) var alerts = AlertSettings()
    @Published private(set) var visits: [Visit] = []
    @Published var undo: UndoBlock?
    let sharing: SharingModel
    private var latest = Snapshot()
    private var lastStatusCheck = 0.0

    init(sample: Bool) {
        sharing = SharingModel(sample: sample)
        if sample {
            collector = nil; engine = nil; recorder = nil
            listFile = Paths.support.appendingPathComponent("blocked.txt")
            shown = Sample.snapshot; latest = shown
            entries = Sample.entries
            store = ExpectedStore(file: FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-sample-\(UUID()).json"))
            status = .waiting("LuLu is not using Wherebound's list yet.")
            ownersLoaded = true
            lulu.installed = true; lulu.filterRunning = true; lulu.prefsReadable = true
            regroup()
            selection = Sample.selected
            if CommandLine.arguments.contains("--blocked") { page = .blocked }
            if CommandLine.arguments.contains("--sharing") { page = .sharing }
            if CommandLine.arguments.contains("--saved") { page = .history; historyTab = .saved; visits = Sample.visits }
            if CommandLine.arguments.contains("--report") { page = .history; historyTab = .report; report = Sample.report }
            profiles = Sample.profiles; profile = profiles[0]
            if CommandLine.arguments.contains("--profiles") { showProfiles = true }
            if CommandLine.arguments.contains("--network") { networkOffer = "sample" }
            if CommandLine.arguments.contains("--aegida") { showAegida = true }
            if CommandLine.arguments.contains("--look") { page = .look; selection = Sample.odd }
            found = [.init(name: "LuLu", appInstalled: true, extensionActive: true, choice: .lulu), .init(name: "Little Snitch", appInstalled: false, extensionActive: true, choice: .littlesnitch),
                     .init(name: "AdGuard", appInstalled: true, extensionActive: false, choice: nil)]
            if CommandLine.arguments.contains("--none") { found = [] }
            if CommandLine.arguments.contains("--setup") || CommandLine.arguments.contains("--none") { showSetup = true }
            if CommandLine.arguments.contains("--admin") { askAdmin = true }
            if CommandLine.arguments.contains("--sheet") { request = Sample.request }
            return
        }
        let d = UserDefaults.standard
        let carried = !args.contains("--support") && Earlier.carryOver(from: d.persistentDomain(forName: Earlier.bundleID), to: d)
        let c = Collector(), r = Recorder(file: Paths.history)
        collector = c; recorder = r
        listFile = Paths.support.appendingPathComponent("blocked.txt")
        let saved = UserDefaults.standard.string(forKey: "blocker").flatMap(BlockerChoice.init)
        do {
            let b = try Self.blocker(saved ?? .lulu)
            engine = try ListEngine(directory: Paths.support, blocker: b, profile: profileStore.active.id)
            pihole = b as? PiHoleBlocker
            if let e = engine, pihole != nil { c.queue.async { try? e.redeliver() } }
            choice = saved ?? .lulu
        } catch {
            engine = nil
            message = "Blocking is off: \(error.localizedDescription)"
        }
        c.onDNS = { [weak self, engine] name, ips, names in
            guard let engine else { return }
            let before = engine.entries
            engine.observe(name: name, addresses: ips, names: names)
            if engine.entries != before { let now = engine.entries; Task { @MainActor in self?.entries = now } }
        }
        c.onChange = { live, ended, now in r.record(live: live, ended: ended, now: now) }
        r.onProblem = { [weak self] p in Task { @MainActor in if self?.message == nil { self?.message = p } } }
        r.onAlert = { [weak self] m in Task { @MainActor in self?.notifier.send(m) } }
        c.ledger = SignerLedger(file: Paths.signers)
        profiles = profileStore.profiles; profile = profileStore.active
        r.setExpected(store)
        loadRecording()
        loadAegida()
        expireBlocks()
        c.onUpdate = { [weak self] s in Task { @MainActor in self?.receive(s) } }
        refreshEngine()
        loadOwners()
        c.start()
        admin.onEnd = { [weak self] in Task { @MainActor in self?.adminEnded() } }
        if saved == nil { openSetup() }
        // macOS gives notification permission per app name, so alerts that were on need it again.
        if carried, alerts.on { Task { if await !notifier.ask() { message = "Alerts are on, but macOS does not allow notifications from Wherebound. Turn them on in System Settings, Notifications." } } }
    }

    // MARK: Choosing a blocker

    static var piHoleSettings: PiHoleClient.Settings? {
        UserDefaults.standard.data(forKey: "pihole").flatMap { try? JSONDecoder().decode(PiHoleClient.Settings.self, from: $0) }
    }

    private static func blocker(_ c: BlockerChoice) throws -> Blocker {
        switch c {
        case .lulu: return try LuLuBlocker(directory: Paths.support)
        case .littlesnitch: return LittleSnitchExport()
        case .viewOnly: return ViewOnly()
        case .pihole:
            guard let s = piHoleSettings else { throw PiHoleClient.Failure.badAddress }
            return PiHoleBlocker(s) { Keychain.get("pihole") }
        }
    }

    func openSetup() {
        showSetup = true
        guard collector != nil else { return }
        Task.detached { let f = Detector.find(); await MainActor.run { self.found = f } }
    }

    /// Hands every saved block to the chosen blocker. The old one stops enforcing them.
    func choose(_ c: BlockerChoice) {
        guard let engine, let collector else { return }
        guard c != choice || c == .pihole else { UserDefaults.standard.set(c.rawValue, forKey: "blocker"); showSetup = false; return }
        switching = true
        let old = pihole
        do {
            let next = try Self.blocker(c)
            collector.queue.async {
                var failure: String?
                do { try engine.use(next) } catch { failure = error.localizedDescription }
                Task { @MainActor [failure] in
                    self.switching = false
                    if let failure { self.message = "The blocker was not changed: \(failure)"; return }
                    UserDefaults.standard.set(c.rawValue, forKey: "blocker")
                    self.choice = c; self.pihole = next as? PiHoleBlocker; self.showSetup = false
                    self.refreshEngine()
                    if let old, c != .pihole {
                        await old.settle()
                        if case .waiting(let why) = old.status() { self.message = "The Pi-hole may still block what Wherebound added. \(why)" }
                    }
                }
            }
        } catch { switching = false; message = error.localizedDescription }
    }

    func exportRules() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Wherebound.lsrules"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try LittleSnitchExport.rules(entries, imported: []).write(to: url, options: .atomic) } catch { message = "The file could not be saved: \(error.localizedDescription)" }
    }

    // MARK: Administrator access

    /// Only ever called from a click on a button that says so.
    func startAdmin() {
        guard !adminBusy, collector != nil else { return }
        adminBusy = true
        Task.detached { [admin] in
            var failure: Error?
            do { try admin.start() } catch { failure = error }
            await MainActor.run { [failure] in
                self.adminBusy = false
                self.adminOn = admin.isOn
                if let failure, failure as? AdminFailure != .declined { self.message = failure.localizedDescription }
                if self.adminOn { self.fillAdminDetails() }
            }
        }
    }
    func stopAdmin() { Task.detached { [admin] in admin.stop() } }
    func uninstallHelper() {
        Task.detached { [admin] in
            do { try admin.uninstall() } catch { if error as? AdminFailure != .declined { await MainActor.run { self.message = error.localizedDescription } } }
            await MainActor.run { self.objectWillChange.send() }
        }
    }

    private func adminEnded() {
        adminOn = false
        adminDetails = [:]; adminAsked = []
        shown = paused ? shown : latest
        regroup()
    }

    /// Asks once per program, and only while the window is visible, so an idle helper can leave.
    private func fillAdminDetails() {
        guard adminOn else { return }
        let want = Dictionary((shown.live + shown.history).compactMap { c in c.process.flatMap { $0.restricted && !adminAsked.contains($0.key) ? ($0.key, $0) : nil } }) { a, _ in a }
        guard !want.isEmpty else { return }
        if adminAsked.count > 4000 { adminAsked = []; adminDetails = [:] }
        adminAsked.formUnion(want.keys)
        Task.detached { [admin] in
            let got = want.values.compactMap(admin.details)
            await MainActor.run {
                guard self.adminOn else { return }
                for d in got { self.adminDetails[d.key] = d }
                self.regroup()
            }
        }
    }

    private func filled(_ c: Connection) -> Connection {
        guard adminOn, let k = c.process?.key, let d = adminDetails[k] else { return c }
        var c = c; c.process = d; return c
    }

    func stop() { collector?.stop(); admin.stop(); sharing.stop(); recorder?.finish() }

    /// Alerts, timed blocks and the protected browser need Wherebound to go on without its window.
    var worksWithoutWindow: Bool { alerts.on || sharing.state != .off || aegidaOn || entries.contains(where: \.isTimed) }

    // MARK: Saved history and alerts

    private func loadRecording() {
        let d = UserDefaults.standard
        // Read all of it first: setting one of these saves them all.
        let on = d.object(forKey: "historyOn") as? Bool ?? true, days = d.object(forKey: "historyDays") as? Int ?? 30
        alerts = d.data(forKey: "alerts").flatMap { try? JSONDecoder().decode(AlertSettings.self, from: $0) } ?? AlertSettings()
        alerts.level = profile.alerts
        loading = true
        historyOn = on; historyDays = days
        loading = false
        recorder?.configure(keep: on, days: days, alerts: alerts)
        notifier.onOpen = { [weak self] q in self?.page = .history; self?.historyTab = .saved; self?.search = q }
    }

    private func saveRecording() {
        guard let recorder, !loading else { return }
        let d = UserDefaults.standard
        d.set(historyOn, forKey: "historyOn"); d.set(historyDays, forKey: "historyDays"); d.set(try? JSONEncoder().encode(alerts), forKey: "alerts")
        recorder.configure(keep: historyOn, days: historyDays, alerts: alerts)
    }

    func change(_ edit: (inout AlertSettings) -> Void) { edit(&alerts); saveRecording() }

    /// Asks macOS for permission only here, when the user turns alerts on.
    func turnOnAlerts(learnDays: Double) {
        Task {
            guard await notifier.ask() else { message = "macOS does not allow notifications from Wherebound. Turn them on in System Settings, Notifications."; return }
            change { $0.on = true; $0.learnUntil = Date().addingTimeInterval(learnDays * 86_400) }
        }
    }

    func loadVisits(days: Double, onlyNew: Bool) async {
        guard let recorder else { return }
        visits = await recorder.totals(since: Date().timeIntervalSince1970 - days * 86_400, matching: search.trimmingCharacters(in: .whitespaces), new: onlyNew)
    }

    func clearHistory() {
        Task {
            if let p = await recorder?.clear() { message = p } else { visits = [] }
            // Nothing is known any more, so learn again before alerting.
            if alerts.on { change { $0.learnUntil = Date().addingTimeInterval(86_400) } }
        }
    }

    // MARK: Timed blocks

    private func expireBlocks() {
        guard let engine, let collector else { return }
        collector.queue.async {
            do {
                let over = try engine.removeExpired()
                if !over.isEmpty { Task { @MainActor in self.refreshEngine() } }
            } catch { let m = error.localizedDescription; Task { @MainActor in if self.message == nil { self.message = "A timed block could not be removed: \(m)" } } }
        }
    }

    func setLength(_ e: BlockEntry, _ l: BlockLength) {
        change { try $0.setLength(e.target, l) }
    }

    func undoLast() {
        guard let u = undo else { return }
        undo = nil
        change { try $0.restore(u.target, to: u.before) }
    }
    private func offerUndo(_ t: BlockTarget, blocked: Bool) {
        let u = UndoBlock(target: t, before: entries.first { $0.target == t }, blocked: blocked)
        undo = u
        Task { try? await Task.sleep(for: .seconds(15)); if undo?.id == u.id { undo = nil } }
    }

    // MARK: Connections

    private func receive(_ s: Snapshot) {
        latest = s
        let now = Date().timeIntervalSince1970
        if now - lastStatusCheck > 8 { lastStatusCheck = now; expireBlocks(); refreshEngine(); checkNetwork() }
        reportToAegida(now)
        if pihole != nil, now - lastRetry > 60 { lastRetry = now; pihole?.retryIfUnreachable() }
        // Nobody is looking: keep collecting, skip the drawing.
        guard !paused, NSApp.occlusionState.contains(.visible) else { return }
        shown = s
        fillAdminDetails()
        regroup()
    }

    private func regroup() {
        let live = shown.live.map(filled), history = shown.history.map(filled)
        liveGroups = groups(live)
        historyGroups = groups(history)
        lookGroups = groups((live + history).filter { $0.assessment.worthALook && !store.contains($0) }, all: true)
        if expected != store.items { expected = store.items }
    }

    private func groups(_ all: [Connection], all everything: Bool = false) -> [RowGroup] {
        let q = search.trimmingCharacters(in: .whitespaces)
        let rows = all.filter { c in
            if !everything, hideLocal, c.isLocal { return false }
            if !everything, let purpose, c.assessment.purpose != purpose { return false }
            return q.isEmpty || [c.app.name, c.name.name, c.owner ?? "", c.process?.searchText ?? "", c.key.remote.ip.description, String(c.key.remote.port)]
                .contains { $0.localizedCaseInsensitiveContains(q) } || c.otherNames.contains { $0.localizedCaseInsensitiveContains(q) }
        }
        let byTitle = Dictionary(grouping: rows) { grouping == .app ? $0.app.name : $0.name.name }
        return byTitle.map { title, rows in
            RowGroup(id: title, title: title, app: grouping == .app ? rows[0].app : nil, rows: rows.sorted {
                ($0.name.name, $0.app.name, $0.firstSeen, $0.key.local.port) < ($1.name.name, $1.app.name, $1.firstSeen, $1.key.local.port)
            })
        }.sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
    }

    func isExpected(_ c: Connection) -> Bool { store.contains(c) }
    func markExpected(_ c: Connection) { do { try store.add(c); recorder?.setExpected(store); regroup() } catch { message = "That could not be saved: \(error.localizedDescription)" } }
    func forget(_ id: String) { do { try store.remove(id); recorder?.setExpected(store); regroup() } catch { message = "That could not be saved: \(error.localizedDescription)" } }

    var selected: Connection? {
        guard let selection else { return nil }
        return (shown.live.first { $0.id == selection } ?? shown.history.first { $0.id == selection }).map(filled)
    }

    // MARK: Blocking

    /// Gathers everything the user should see before a block is written.
    func askToBlock(_ c: Connection) {
        let named = c.name.source >= .dns ? c.name.name : nil
        let ip = c.key.remote.ip
        guard let collector else { return }
        let all = latest.live + latest.history
        Task.detached {
            let (ips, others) = collector.related(name: named, ip: ip)
            let pub = ips.filter(\.isPublic)
            let apps = Set(all.filter { ips.contains($0.key.remote.ip) }.map(\.app.name) + [c.app.name])
            let target: BlockTarget = named.map { .name($0) } ?? .ip(ip.description)
            let r = BlockRequest(target: target, addresses: pub, otherNames: others, apps: apps,
                                 critical: ListEngine.criticalReason(target, addresses: pub, apps: apps)
                                    ?? others.lazy.compactMap(Hostname.criticalReason).first)
            await MainActor.run { self.request = r }
        }
    }

    func block(_ r: BlockRequest, _ length: BlockLength, onlyHere: Bool) {
        let here = onlyHere ? profile.id : nil
        offerUndo(r.target, blocked: true)
        change { try $0.block(r.target, addresses: r.addresses, apps: r.apps, confirmed: r.critical != nil, length: length, onlyIn: here) }
    }
    func unblock(_ t: BlockTarget) { offerUndo(t, blocked: false); change { try $0.unblock(t) } }

    func isListed(_ c: Connection) -> Bool {
        let ip = c.key.remote.ip.description
        return entries.contains { $0.applies(in: profile.id) && ($0.target.description == c.name.name || $0.target.description == ip || $0.addresses.contains(ip)) }
    }

    func importExistingList() {
        guard !lulu.blockList.isEmpty, !lulu.blockList.hasPrefix("http") else { return }
        do {
            let text = try String(contentsOfFile: (lulu.blockList as NSString).expandingTildeInPath, encoding: .utf8)
            change { [weak self] e in
                let r = try e.importLines(text)
                Task { @MainActor in self?.message = "Imported \(r.kept) lines. Skipped \(r.skipped) that were local, invalid, or belong to Apple or Tailscale." }
            }
        } catch { message = "The existing list could not be read: \(error.localizedDescription)" }
    }

    private func change(_ work: @escaping (ListEngine) throws -> Void) {
        guard let engine, let collector else { return }
        collector.queue.async {
            do { try work(engine) } catch { let m = error.localizedDescription; Task { @MainActor in self.message = m } }
            Task { @MainActor in self.refreshEngine() }
        }
    }

    func refreshEngine() {
        guard let engine, let collector else { return }
        let live = latest.live, byAddress = choice == .lulu, here = profile.id, since = profileSince
        collector.queue.async {
            let l = LuLuStatus.read(), st = engine.status(), es = engine.entries, n = engine.importedCount
            let problem = engine.problem
            Task.detached {
                var shared: [BlockTarget: [String]] = [:], leaking = Set<BlockTarget>()
                for e in es {
                    let ips = Set(e.addresses.compactMap { IPAddress($0) } + [IPAddress(e.target.description)].compactMap { $0 })
                    shared[e.target] = Set(ips.flatMap { collector.related(name: nil, ip: $0).otherNames }).subtracting([e.target.description]).sorted()
                    // Proof against over-claiming: data still arriving on a connection opened after the block.
                    if st == .active, byAddress, e.applies(in: here), live.contains(where: {
                        ips.contains($0.key.remote.ip) && $0.firstSeen > max(e.created, since).timeIntervalSince1970 + 15 && ($0.bytesIn ?? 0) > 0
                    }) { leaking.insert(e.target) }
                }
                await MainActor.run { [shared, leaking] in
                    // Assign only real changes: every assignment redraws the window.
                    if self.lulu != l { self.lulu = l }
                    if self.status != st { self.status = st }
                    if self.entries != es { self.entries = es }
                    if self.importedCount != n { self.importedCount = n }
                    if self.shared != shared { self.shared = shared }
                    if self.stillConnecting != leaking { self.stillConnecting = leaking }
                    if let problem { self.message = problem }
                }
            }
        }
    }

    // MARK: Signatures

    func acceptSigner(_ c: Connection) {
        guard let path = c.process?.path ?? c.app.executablePath else { return }
        collector?.acceptSigner(path); acceptedSigners.insert(path)
    }

    // MARK: Weekly report

    func loadReport(weeksAgo: Int) async {
        guard let recorder else { return }
        let end = Date().addingTimeInterval(-Double(weeksAgo) * 7 * 86_400)
        report = await recorder.report(from: end.addingTimeInterval(-7 * 86_400), to: end)
    }

    func exportReport() {
        guard let report else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Wherebound report.md"
        panel.message = "The report lists your apps and the sites they contacted."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try Data(report.text().utf8).write(to: url, options: .atomic) } catch { message = "The file could not be saved: \(error.localizedDescription)" }
    }

    // MARK: Profiles

    private func editProfiles(_ work: (inout ProfileStore) throws -> Void) {
        guard collector != nil else { return }
        do { try work(&profileStore) } catch { message = "The profile could not be saved: \(error.localizedDescription)" }
        profiles = profileStore.profiles; profile = profileStore.active
        if alerts.level != profile.alerts { change { $0.level = profile.alerts } }
    }

    /// Hands the blocker this profile's blocks. Every block stays saved either way.
    func useProfile(_ id: String, note: String? = nil) {
        guard let collector, id != profile.id, let p = profiles.first(where: { $0.id == id }) else { return }
        collector.queue.async { [engine] in
            var failure: String?
            do { try engine?.switchProfile(id) } catch { failure = error.localizedDescription }
            Task { @MainActor [failure] in
                if let failure { self.message = "The profile was not changed: \(failure)"; return }
                self.profileSince = Date()
                self.editProfiles { try $0.activate(id) }
                self.refreshEngine()
                if let note { self.say(note.replacingOccurrences(of: "%", with: p.name)) }
            }
        }
    }
    private func say(_ text: String) {
        profileNote = text
        Task { try? await Task.sleep(for: .seconds(20)); if profileNote == text { profileNote = nil } }
    }

    func save(_ p: Profile) { editProfiles { try $0.put(p) } }
    /// A profile that is the only place for some block stays, so no block gets lost.
    func blocksOnly(in p: Profile) -> Int { entries.filter { e in e.profiles.map { ids in !profiles.contains { $0.id != p.id && ids.contains($0.id) } } ?? false }.count }
    func remove(_ p: Profile) { guard blocksOnly(in: p) == 0 else { return }; editProfiles { try $0.remove(p.id) } }
    func setProfiles(_ e: BlockEntry, _ ids: [String]?) { change { try $0.setProfiles(e.target, ids) } }

    func linkNetwork(to id: String) {
        guard let n = networkOffer else { return }
        networkOffer = nil
        editProfiles { try $0.assign(n, to: id) }
        useProfile(id)
    }
    func linkCurrentNetwork(to id: String) {
        let key = profileStore.key
        Task.detached { let n = NetworkID.current(key: key); await MainActor.run {
            guard let n else { self.message = "This network can't be recognised. Switch profiles by hand here."; return }
            self.networkOffer = nil
            self.editProfiles { try $0.assign(n, to: id) }
            self.say("This network now uses the profile “\(self.profiles.first { $0.id == id }?.name ?? "")”.")
            self.useProfile(id)
        } }
    }
    func unlinkNetworks(_ p: Profile) { var q = p; q.networks = []; save(q) }

    private func checkNetwork() {
        guard profiles.count > 1 else { return }
        let key = profileStore.key
        Task.detached { let n = NetworkID.current(key: key); await MainActor.run {
            switch self.profileStore.see(n) {
            case .stay: break
            case .use(let id): self.networkOffer = nil; self.useProfile(id, note: "Switched to the profile “%” for this network.")
            case .offer(let n): self.networkOffer = n
            }
        } }
    }

    // MARK: Aegida

    static var aegidaSettings: AegidaLink.Settings? { UserDefaults.standard.data(forKey: "aegida").flatMap { try? JSONDecoder().decode(AegidaLink.Settings.self, from: $0) } }

    private func loadAegida() {
        guard Self.aegidaSettings != nil, UserDefaults.standard.bool(forKey: "aegidaOn") else { return }
        aegidaOn = true; aegidaState = "On. Nothing sent yet since Wherebound opened."
    }

    /// What would go out now, or a made-up item.
    func aegidaPreview() -> (text: String, real: Bool) {
        let items = oddItems(latest.live)
        return items.isEmpty ? (AegidaLink.preview([AegidaLink.example]), false) : (AegidaLink.preview(items), true)
    }
    private func oddItems(_ c: [Connection]) -> [Visit] { AegidaLink.items(c.filter { !store.contains($0) }, now: Date().timeIntervalSince1970) }

    /// Called only from the button under the preview.
    func connectAegida(_ s: AegidaLink.Settings, code: String) async throws {
        let link = try AegidaLink(s)
        defer { link.close() }
        let token = try await link.enroll(code: code)
        try Keychain.set(token, for: "aegida")
        UserDefaults.standard.set(try JSONEncoder().encode(s), forKey: "aegida")
        UserDefaults.standard.set(true, forKey: "aegidaOn")
        aegidaSent = []; aegidaNext = 0
        aegidaOn = true; aegidaState = "On. Nothing sent yet."
    }
    func disconnectAegida() {
        try? Keychain.set(nil, for: "aegida")
        UserDefaults.standard.removeObject(forKey: "aegida"); UserDefaults.standard.removeObject(forKey: "aegidaOn")
        aegidaOn = false; aegidaState = "Off"; aegidaSent = []
    }

    /// New items within half a minute, open ones again every quarter of an hour.
    private func reportToAegida(_ now: Double) {
        guard aegidaOn, !aegidaBusy, now >= aegidaNext else { return }
        aegidaNext = now + 30
        let again = now - aegidaRefresh > 900
        var items = oddItems(latest.live + latest.history).filter { !aegidaSent.contains($0.id) }
        if again { items += oddItems(latest.live).filter { i in !items.contains { $0.id == i.id } } }
        guard !items.isEmpty, let s = Self.aegidaSettings else { return }
        aegidaBusy = true
        Task.detached { [items] in
            var failure: Error?
            do {
                guard let token = Keychain.get("aegida") else { throw AegidaLink.Failure.signedOut }
                let link = try AegidaLink(s)
                defer { link.close() }
                try await link.send(items, token: token)
            } catch { failure = error }
            await MainActor.run { [failure] in
                self.aegidaBusy = false
                guard self.aegidaOn else { return }
                if let failure { self.aegidaNext = now + 300; self.aegidaState = "Not sent: \(failure.localizedDescription)"; return }
                if self.aegidaSent.count > 5000 { self.aegidaSent = [] }
                self.aegidaSent.formUnion(items.map(\.id))
                if again { self.aegidaRefresh = now }
                self.aegidaState = "On. Last sent \(Date().formatted(date: .omitted, time: .shortened)), \(items.count) item\(items.count == 1 ? "" : "s")."
            }
        }
    }

    func openLuLu() { NSWorkspace.shared.openApplication(at: LuLuStatus.app, configuration: .init()) }

    // MARK: Owner table

    private func loadOwners() {
        Task.detached(priority: .utility) { [collector] in
            guard let t = ASNTable(file: Paths.owners) else { return }
            collector?.setOwners(t)
            await MainActor.run { self.ownersLoaded = true }
        }
    }

    /// Runs only when the user clicks the button.
    func downloadOwners() {
        guard !downloading else { return }
        downloading = true
        Task.detached {
            var failure: String?
            do {
                let (tmp, response) = try await URLSession.shared.download(from: ASNTable.downloadURL)
                defer { try? FileManager.default.removeItem(at: tmp) }
                guard (response as? HTTPURLResponse)?.statusCode == 200, let t = ASNTable(file: tmp), t.count > 100_000
                else { throw CocoaError(.fileReadCorruptFile) }
                try? FileManager.default.removeItem(at: Paths.owners)
                try FileManager.default.moveItem(at: tmp, to: Paths.owners)
            } catch { failure = "The owner table could not be downloaded: \(error.localizedDescription)" }
            await MainActor.run { [failure] in
                self.downloading = false
                if let failure { self.message = failure } else { self.loadOwners() }
            }
        }
    }
}
