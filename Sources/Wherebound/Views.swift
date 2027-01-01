// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import WhereboundCore
import SwiftUI

struct WhereboundApp: App {
    @NSApplicationDelegateAdaptor(Delegate.self) private var delegate

    var body: some Scene {
        Window("Wherebound", id: "main") {
            ContentView().environmentObject(delegate.model).frame(minWidth: 1060, minHeight: 480)
        }
        .defaultSize(width: 1280, height: 900)
        Settings { SettingsView().environmentObject(delegate.model) }
    }
}

@MainActor
final class Delegate: NSObject, NSApplicationDelegate {
    private let args = CommandLine.arguments
    lazy var model = AppModel(sample: args.contains("--sample"))

    func applicationDidFinishLaunching(_ n: Notification) {
        NSApp.setActivationPolicy(.regular)
        if let i = args.firstIndex(of: "--snapshot"), let path = args.dropFirst(i + 1).first, args.contains("--sample") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { Self.snapshot(to: path) }
        } else { NSApp.activate() }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ a: NSApplication) -> Bool { !model.worksWithoutWindow }
    func applicationWillTerminate(_ n: Notification) { model.stop() }

    /// Draws the window into a PNG. Uses sample data only, and no screen recording.
    private static func snapshot(to path: String) {
        guard let view = (NSApp.windows.first(where: \.isSheet) ?? NSApp.windows.first(where: \.isVisible))?.contentView?.superview,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { exit(1) }
        view.cacheDisplay(in: view.bounds, to: rep)
        do { try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: path)) } catch { exit(1) }
        exit(0)
    }
}

struct ContentView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            Notices()
            if model.page == .history { HistoryTabs(); Divider() }
            if model.page == .live || model.page == .history && !model.savedHistory { FilterBar(); Divider() }
            switch model.page {
            case .live: ConnectionList(groups: model.liveGroups, live: true)
            case .look: LookView()
            case .history:
                switch model.historyTab {
                case .session: ConnectionList(groups: model.historyGroups, live: false)
                case .saved: SavedHistory()
                case .report: ReportView()
                }
            case .blocked: BlockedView()
            case .sharing: SharingView(sharing: model.sharing)
            }
            Divider()
            StatusBar()
        }
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Picker("View", selection: $model.page) {
                    ForEach(Page.allCases) { Label($0.rawValue, systemImage: $0.icon).tag($0) }
                }.pickerStyle(.segmented).labelStyle(.titleOnly)
            }
        }
        .searchable(text: $model.search, prompt: "App, name, command, path or IP")
        .sheet(item: $model.request) { BlockSheet(request: $0) }
        .sheet(isPresented: $model.showSetup) { SetupView() }
        .sheet(isPresented: $model.showProfiles) { ProfilesSheet() }
        .sheet(isPresented: $model.showAegida) { AegidaSheet() }
        .sheet(isPresented: $model.askAdmin) { AdminSheet() }
        .alert("Wherebound", isPresented: Binding(get: { model.message != nil }, set: { if !$0 { model.message = nil } })) {
            Button("OK") {}
        } message: { Text(model.message ?? "") }
    }
}

struct FilterBar: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        HStack(spacing: 16) {
            Picker("Group by", selection: $model.grouping) {
                ForEach(Grouping.allCases) { Text($0.rawValue).tag($0) }
            }.pickerStyle(.segmented).fixedSize()
            Picker("Purpose", selection: $model.purpose) {
                Text("Any").tag(Purpose?.none)
                Divider()
                ForEach(Purpose.allCases) { Text($0.title).tag(Purpose?.some($0)) }
            }.fixedSize()
            Toggle("Hide local", isOn: $model.hideLocal).help("Hide this Mac, the home network and Tailscale")
            Spacer()
            Button { model.paused.toggle() } label: {
                Label(model.paused ? "Resume" : "Pause", systemImage: model.paused ? "play.fill" : "pause.fill")
            }.help(model.paused ? "Resume the list" : "Freeze the list. Recording goes on.")
        }
        .padding(.horizontal, 14).padding(.vertical, 8)
    }
}

struct Notices: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        if let u = model.undo {
            Notice(icon: u.blocked ? "hand.raised.fill" : "hand.raised.slash", tint: .blue, text: u.blocked ? "Added \(u.target.description) to your blocks." : "Removed \(u.target.description) from your blocks.") {
                Button("Undo") { model.undoLast() }.keyboardShortcut("z")
            }
        }
        if model.networkOffer != nil {
            Notice(icon: "wifi", tint: .blue, text: "No profile is linked to this network. You are using “\(model.profile.name)”.") {
                Menu("Choose a profile") { ForEach(model.profiles) { p in Button(p.name) { model.linkNetwork(to: p.id) } } }.fixedSize()
                Button("Not now") { model.networkOffer = nil }
            }
        }
        if let n = model.profileNote { Notice(icon: "person.crop.rectangle.stack", tint: .blue, text: n) }
        if let p = model.shown.collectorProblem {
            Notice(icon: "exclamationmark.triangle.fill", tint: .orange, text: "Connections can't be read right now. \(p)")
        }
        if let e = model.shown.captureError {
            Notice(icon: "eye.slash", tint: .orange,
                   text: "Names from DNS and TLS are off, so you'll see reverse DNS or the owner instead. \(e)")
        }
        if !model.ownersLoaded {
            Notice(icon: "building.2", tint: .blue, text: "Company names need a table from iptoasn.com (about 11 MB). Lookups then stay on this Mac.") {
                Button(model.downloading ? "Downloading…" : "Download") { model.downloadOwners() }.disabled(model.downloading)
            }
        }
    }
}

struct Notice<Action: View>: View {
    let icon: String, tint: Color, text: String
    @ViewBuilder var action: Action
    init(icon: String, tint: Color, text: String, @ViewBuilder action: () -> Action = { EmptyView() }) {
        self.icon = icon; self.tint = tint; self.text = text; self.action = action()
    }
    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: icon).foregroundStyle(tint)
            Text(text).fixedSize(horizontal: false, vertical: true)
            Spacer()
            action
        }
        .padding(.horizontal, 14).padding(.vertical, 8)
        .background(tint.opacity(0.1))
    }
}

struct StatusBar: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        HStack(spacing: 14) {
            if model.page != .blocked, model.page != .sharing, !(model.page == .history && model.savedHistory) {
                Text("\((model.page == .look ? model.lookGroups : model.page == .history ? model.historyGroups : model.liveGroups).reduce(0) { $0 + $1.rows.count }) connections shown")
            }
            if model.shown.droppedPackets > 0 { Text("\(model.shown.droppedPackets) packets missed").help("This Mac was too busy to read every packet, so some names and protocols may be missing.") }
            if model.paused { Label("Paused", systemImage: "pause.fill").foregroundStyle(.orange) }
            Spacer()
            ProfileMenu()
            if !model.shown.captureInterfaces.isEmpty { Text("Reading names on \(model.shown.captureInterfaces.joined(separator: ", "))") }
            if model.adminOn {
                Menu { Button("Stop administrator access") { model.stopAdmin() } } label: { Label("Administrator access on", systemImage: "lock.open.fill") }
                    .menuStyle(.borderlessButton).fixedSize().tint(.orange)
            }
            Text(model.blockingSummary)
        }
        .font(.caption).foregroundStyle(.secondary)
        .padding(.horizontal, 14).padding(.vertical, 6)
    }
}

@MainActor
enum Icons {
    private static var cache: [String: NSImage] = [:]
    static func icon(_ app: AppIdentity) -> NSImage {
        let path = app.bundlePath ?? app.executablePath ?? ""
        if let i = cache[path] { return i }
        let i = path.isEmpty ? NSImage(systemSymbolName: "questionmark.app", accessibilityDescription: nil)! : NSWorkspace.shared.icon(forFile: path)
        i.size = NSSize(width: 18, height: 18)
        cache[path] = i
        return i
    }
}

struct ConnectionList: View {
    @EnvironmentObject var model: AppModel
    let groups: [RowGroup]
    let live: Bool

    var body: some View {
        HStack(spacing: 0) {
            if groups.isEmpty {
                ContentUnavailableView(
                    model.search.isEmpty ? (live ? "No connections yet" : "Nothing has ended yet") : "No matches",
                    systemImage: "network",
                    description: Text(model.search.isEmpty ? (live ? "New connections appear within about two seconds." : "Connections move here when they close. This list, with its commands and folders, is cleared when you quit.") : "Try another app, name or IP."))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                // Not a List: its table logs layout errors when rows change every two seconds.
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(groups) { g in
                            header(g)
                            if !model.collapsed.contains(g.id) { ForEach(g.rows) { row($0, in: g) } }
                        }
                    }
                    .padding(.horizontal, 10).padding(.bottom, 10)
                }
            }
            if let c = model.selected {
                Divider()
                Detail(c: c).id(c.id).frame(width: 360)
            }
        }
        .frame(maxHeight: .infinity)
    }

    private func header(_ g: RowGroup) -> some View {
        let closed = model.collapsed.contains(g.id)
        return Button {
            if closed { model.collapsed.remove(g.id) } else { model.collapsed.insert(g.id) }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: closed ? "chevron.right" : "chevron.down").font(.caption2).foregroundStyle(.secondary).frame(width: 10)
                if let app = g.app { Image(nsImage: Icons.icon(app)) }
                Text(g.title).font(.headline).lineLimit(1)
                Text("\(g.rows.count)").foregroundStyle(.secondary).monospacedDigit()
                Spacer()
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).padding(.top, 12).padding(.bottom, 2)
        .accessibilityLabel("\(g.title), \(g.rows.count) connections, \(closed ? "collapsed" : "expanded")")
    }

    private func row(_ c: Connection, in g: RowGroup) -> some View {
        let chosen = model.selection == c.id
        return Button { model.selection = chosen ? nil : c.id } label: {
            ConnectionRow(c: c, byApp: g.app != nil, listed: model.isListed(c))
                .padding(.leading, 16).padding(.trailing, 8).padding(.vertical, 3)
                .background(chosen ? Color.accentColor.opacity(0.25) : .clear, in: RoundedRectangle(cornerRadius: 6))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(chosen ? .isSelected : [])
        .contextMenu {
            Button("Block \(c.name.source >= .dns ? c.name.name : c.key.remote.ip.description)…") { model.askToBlock(c) }.disabled(c.isLocal)
        }
    }
}

struct SourceBadge: View {
    let source: NameSource
    var body: some View {
        Text(source.label).font(.caption2.weight(.medium))
            .padding(.horizontal, 6).padding(.vertical, 1)
            .background((source >= .dns ? Color.green : .gray).opacity(0.18), in: Capsule())
            .help(source.explanation)
    }
}

func size(_ b: UInt64?) -> String { b.map { Int64(clamping: $0).formatted(.byteCount(style: .file)) } ?? "–" }

struct ConnectionRow: View {
    let c: Connection, byApp: Bool, listed: Bool
    var body: some View {
        HStack(spacing: 10) {
            if !byApp { Image(nsImage: Icons.icon(c.app)) }
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(byApp ? c.name.name : c.app.name).lineLimit(1).truncationMode(.middle)
                    if byApp { SourceBadge(source: c.name.source).fixedSize() }
                    if listed { Image(systemName: "hand.raised.fill").foregroundStyle(.red).help("On your block list").accessibilityLabel("On your block list") }
                }
                if let what = c.process?.summary {
                    Text(what).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle).help("What is running")
                }
                Text([c.owner, "\(c.key.remote.ip)"].compactMap { $0 }.joined(separator: " · "))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 12)
            PurposeTag(a: c.assessment).frame(width: 176, alignment: .leading)
            VStack(alignment: .trailing, spacing: 1) {
                Text("↓ \(size(c.bytesIn))")
                Text("↑ \(size(c.bytesOut))")
            }.frame(width: 84, alignment: .trailing)
            VStack(alignment: .trailing, spacing: 1) {
                Text(Date(timeIntervalSince1970: c.ended ? c.lastSeen : c.firstSeen), format: .dateTime.hour().minute().second())
                    .help(c.ended ? "Last seen" : "First seen")
                Text("\(c.key.proto.rawValue) \(String(c.key.remote.port))").font(.caption).foregroundStyle(.secondary)
            }.frame(width: 88, alignment: .trailing)
        }
        .font(.callout).monospacedDigit().padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}

struct Detail: View {
    @EnvironmentObject var model: AppModel
    let c: Connection
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(c.name.name).font(.title3.weight(.semibold)).textSelection(.enabled)
                        SourceBadge(source: c.name.source)
                    }
                    Spacer()
                    Button { model.selection = nil } label: { Image(systemName: "xmark") }.buttonStyle(.borderless).accessibilityLabel("Close details")
                }
                Text(c.name.source.explanation).font(.callout).foregroundStyle(.secondary)
                if model.isListed(c) {
                    Text(model.status == .active ? "On your block list, and \(model.choice.title) is using it." : "On your block list, but nothing enforces it yet.").font(.callout)
                } else {
                    Button("Block…") { model.askToBlock(c) }.controlSize(.large).disabled(c.isLocal)
                    if c.isLocal { Text("Local and Tailscale destinations can't be blocked here.").font(.caption).foregroundStyle(.secondary) }
                }
                Divider()
                PurposeSection(c: c)
                Divider()
                ProcessSection(c: c)
                Divider()
                if let o = c.owner { field("Address owner", o) }
                field("Address", "\(c.key.remote.ip), \(c.key.proto.rawValue) port \(String(c.key.remote.port))")
                field("Received / sent", "\(size(c.bytesIn)) / \(size(c.bytesOut))")
                field(c.ended ? "First seen, ended about" : "First seen, last seen", "\(time(c.firstSeen)), \(time(c.lastSeen))")
                if !c.otherNames.isEmpty { field("Other names on this address", c.otherNames.prefix(12).joined(separator: "\n")) }
                Text("Wherebound can't show which page or file is fetched. HTTPS encrypts that.").font(.caption).foregroundStyle(.secondary)
            }
            .padding(16).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
    private func time(_ t: Double) -> String { Date(timeIntervalSince1970: t).formatted(date: .omitted, time: .standard) }
}

func field(_ label: String, _ value: String, mono: Bool = false) -> some View {
    VStack(alignment: .leading, spacing: 1) {
        Text(label).font(.caption).foregroundStyle(.secondary)
        Text(value).font(mono ? .callout.monospaced() : .callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
    }
}

/// What on this Mac is behind a connection. Nothing shown here is saved.
struct ProcessSection: View {
    let c: Connection
    @State private var revealed = false
    @State private var label: String?
    @State private var showFiles = false
    @EnvironmentObject var model: AppModel
    private static let admins = "macOS shows this only to administrators."

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 6) {
                Image(nsImage: Icons.icon(c.app))
                Text(c.app.name).font(.headline)
                if model.alerts.on {
                    Spacer()
                    let quiet = model.alerts.isMuted(c.app.name)
                    Button(quiet ? "Alerts muted" : "Mute alerts") { model.change { $0.muted.insert(c.app.name) } }.controlSize(.small).disabled(quiet).help("No alerts about new places this app contacts")
                }
            }
            if let p = c.process {
                if case .file(let f) = p.script {
                    pathField("Script", f)
                } else if case .module(let m) = p.script { field("Runs", Untrusted.clean(m), mono: true) }
                command(p)
                if let d = p.workingDirectory { pathField("Working folder", d) } else if p.restricted { field("Working folder", model.adminOn ? "Not available" : Self.admins) }
                if p.restricted, !model.adminOn {
                    Button(model.adminBusy ? "Waiting for macOS…" : "Show administrator details…") { model.askAdmin = true }.controlSize(.small).disabled(model.adminBusy)
                }
                if let path = p.path { pathField("Program file", path) }
                field("Started by", p.chain.count > 1 ? p.chain.map(\.name).joined(separator: " › ") : "Not available")
                if let label { field("launchd job", label, mono: true) }
                field("User, process ID, started", "\(p.user), \(String(p.key.pid)), \(p.key.started.formatted(date: .abbreviated, time: .standard))")
                DisclosureGroup("Files it has open", isExpanded: $showFiles) { if showFiles { OpenFilesView(key: p.key, admin: p.restricted && model.adminOn ? model.admin : nil).id(model.adminOn).padding(.top, 6) } }
            } else {
                Text("The program ended before its details could be read.").font(.callout).foregroundStyle(.secondary)
                if let path = c.app.executablePath { pathField("Program file", path) }
            }
        }
        .task {
            if let p = c.process, p.chain.contains(where: { $0.pid > 1 }), !CommandLine.arguments.contains("--sample") { label = await LaunchdLabels.shared.label(for: p) }
        }
    }

    @ViewBuilder private func command(_ p: ProcessDetails) -> some View {
        if let text = p.command(revealed: revealed) {
            VStack(alignment: .leading, spacing: 4) {
                field("Command", text, mono: true)
                HStack {
                    Button("Copy") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(text, forType: .string) }
                    if p.hasHiddenSecrets {
                        Button(revealed ? "Hide secrets" : "Show secrets") { revealed.toggle() }
                            .help("Likely passwords and keys are hidden. Copy copies what you see.")
                    }
                }.controlSize(.small)
            }
        } else { field("Command", "Not available") }
    }

    private func pathField(_ label: String, _ path: String) -> some View {
        HStack(alignment: .bottom, spacing: 4) {
            field(label, Untrusted.clean(path), mono: true)
            Spacer(minLength: 0)
            Button { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)]) } label: { Image(systemName: "magnifyingglass.circle") }
                .buttonStyle(.borderless).help("Reveal in Finder").accessibilityLabel("Reveal \(label.lowercased()) in Finder").disabled(!path.hasPrefix("/"))
        }
    }
}

struct OpenFilesView: View {
    let key: ProcessKey
    let admin: AdminSession?
    @State private var result: OpenFilesResult?
    @State private var showSystem = false
    @State private var round = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Toggle("Show system files", isOn: $showSystem).controlSize(.small)
                Spacer()
                Button { round += 1 } label: { Image(systemName: "arrow.clockwise") }.buttonStyle(.borderless).help("Refresh").accessibilityLabel("Refresh open files")
            }
            switch result {
            case nil: ProgressView().controlSize(.small)
            case .restricted: Text("macOS shows this only to administrators.")
            case .exited: Text("This program has ended.")
            case .files(let all):
                let shown = all.filter { showSystem || !$0.isSystem }
                if shown.isEmpty { Text(all.isEmpty ? "No files open right now." : "Only system files are open right now.").foregroundStyle(.secondary) }
                ForEach(shown.prefix(300)) { f in
                    Text(Untrusted.clean(f.path) + (f.writable ? "  (can write)" : "")).font(.caption.monospaced()).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if shown.count > 300 { Text("\(shown.count - 300) more not shown") }
                Text("Open now. This does not mean they are being sent.").font(.caption).foregroundStyle(.secondary)
            }
        }
        .font(.callout)
        .task(id: round) {
            let key = key, admin = admin
            result = await Task.detached { admin?.openFiles(key) ?? Processes.openFiles(key) }.value
        }
    }
}

struct PurposeTag: View {
    let a: Assessment
    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            HStack(spacing: 4) {
                if a.worthALook { Image(systemName: "eye").foregroundStyle(.orange).help("Worth a look").accessibilityLabel("Worth a look") }
                Text(a.purpose == .unknown ? "Unknown" : "Likely \(a.purpose.sentence)").foregroundStyle(a.purpose == .unknown ? .secondary : .primary).lineLimit(1)
            }
            if a.confidence > .none { Text("\(a.confidence.title) confidence").font(.caption).foregroundStyle(.secondary) }
        }
        .help(a.reasons.joined(separator: "\n"))
    }
}

extension Purpose {
    /// The title inside a sentence, keeping names such as VPN and AI in capitals.
    var sentence: String { self == .vpn || self == .ai ? title : title.prefix(1).lowercased() + title.dropFirst() }
}

/// What the connection is probably for, and why. A judgement by fixed rules, never a fact.
struct PurposeSection: View {
    @EnvironmentObject var model: AppModel
    let c: Connection
    private var a: Assessment { c.assessment }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(a.purpose == .unknown ? "Purpose unknown" : "Likely \(a.purpose.sentence), \(a.confidence.title) confidence").font(.headline)
            if a.worthALook {
                VStack(alignment: .leading, spacing: 4) {
                    Label("Worth a look", systemImage: "eye").foregroundStyle(.orange)
                    bullets(a.concerns)
                    if model.isExpected(c) { Text("You marked this as expected.").font(.caption).foregroundStyle(.secondary) }
                    else { Button("This is expected") { model.markExpected(c) }.controlSize(.small).help("Stops listing this app with this destination") }
                }
            }
            if a.reasons.isEmpty { Text("Nothing seen points clearly to one purpose.").font(.callout).foregroundStyle(.secondary) } else { bullets(a.reasons) }
            if let p = a.alsoPossible { Text("It could also be \(p.sentence).").font(.callout) }
            SignatureFields(c: c)
            if let h = c.http {
                if h.method != nil { field("Unencrypted request", [h.method, h.host, h.path].compactMap { $0 }.joined(separator: " "), mono: true) }
                if let g = h.agent { field("Calls itself", g) }
                if let t = h.contentType { field("Content type", t) }
            }
            if let t = c.tls {
                field("Encryption offered", (["TLS \(t.version ?? "unknown version")"] + (t.alpn.isEmpty ? [] : ["for " + t.alpn.joined(separator: ", ")])).joined(separator: " "))
                if let j = t.ja4 { field("TLS fingerprint (JA4)", j, mono: true) }
            }
            Text(hidden).font(.caption).foregroundStyle(.secondary)
            ExplainView(c: c)
        }
    }

    private var hidden: String {
        if c.http != nil { return "This connection is not encrypted. Wherebound reads only the start of it, leaves out anything after a ?, and never saves it." }
        if c.wire == .quic { return "Not visible: the contents and the server name inside QUIC, because they are encrypted." }
        if c.tls != nil || c.wire == .ssh { return "Not visible: the contents are encrypted." }
        return "Not visible: the start of this connection was missed or not recognised, so its contents are unknown."
    }

    private func bullets(_ items: [String]) -> some View {
        ForEach(items, id: \.self) { Text("• " + $0).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled) }
    }
}

/// Sends a short masked summary to Ollama on this Mac, and only on a click.
struct ExplainView: View {
    /// Sample runs keep their choices away from the real settings.
    private static let settings: UserDefaults? = args.contains("--sample") ? UserDefaults(suiteName: "local.wherebound.sample") : nil
    let c: Connection
    private static let ollama = Ollama()
    @AppStorage("explainModel", store: settings) private var chosen = ""
    @AppStorage("explainAllowed", store: settings) private var allowed = false
    @State private var asking = false
    @State private var models: [Ollama.Model] = []
    @State private var answer: String?
    @State private var failure: String?
    @State private var work: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Button(work == nil ? "Explain with local AI" : "Stop") { work == nil ? start() : stop() }.controlSize(.small)
                    .help("Sends the app, destination and masked command to Ollama on this Mac. Nothing leaves the Mac.")
                if work != nil { ProgressView().controlSize(.small) }
                if !models.isEmpty {
                    Picker("Model", selection: $chosen) { ForEach(models) { Text($0.name).tag($0.name) } }.labelsHidden().controlSize(.small).disabled(work != nil)
                }
            }
            if let failure { Text(failure).font(.callout).foregroundStyle(.secondary) }
            if let answer {
                Text("AI explanation, may be wrong").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                Text(verbatim: answer).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
        }
        .onDisappear { stop() }
        .onAppear { if args.contains("--sample"), args.contains("--ask") { start() } }
        .sheet(isPresented: $asking) { ask }
    }

    /// Shown before a local model is used for the first time, or after it was turned off.
    private var ask: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Use a local AI model to explain connections?").font(.title3.weight(.semibold))
            Text("Ollama on this Mac has \(models.count) model\(models.count == 1 ? "" : "s") that run\(models.count == 1 ? "s" : "") here. Models hosted elsewhere are left out. Wherebound uses it only when you click Explain, and the answer never blocks or relabels anything.")
                .fixedSize(horizontal: false, vertical: true)
            Picker("Model", selection: $chosen) { ForEach(models) { Text("\($0.name) (\(ByteCountFormatter.string(fromByteCount: $0.bytes, countStyle: .file)))").tag($0.name) } }
            Text("This would be sent for the selected connection. It stays on this Mac. Likely passwords are masked, but check it.").font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ScrollView { Text(verbatim: ConnectionSummary(c).prompt).font(.caption.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(8) }
                .frame(height: 220).background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 6))
            HStack {
                Text("You can turn this off in Settings.").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Not now", role: .cancel) { asking = false }.keyboardShortcut(.cancelAction)
                Button("Allow and explain") { allowed = true; asking = false; start() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20).frame(width: 560)
    }

    private func stop() { work?.cancel(); work = nil }

    private func start() {
        failure = nil; answer = nil
        let summary = ConnectionSummary(c)
        work = Task {
            do {
                models = try await Self.ollama.models()
                guard let m = models.first(where: { $0.name == chosen }) ?? Ollama.suggested(models) else { throw Ollama.Failure.noModels }
                chosen = m.name
                guard allowed else { asking = true; work = nil; return }
                let text = try await Self.ollama.explain(summary, model: m)
                if !Task.isCancelled { answer = text }
            } catch { if !Task.isCancelled { failure = error.localizedDescription } }
            if !Task.isCancelled { work = nil }
        }
    }
}

/// Only connections with concrete oddities, minus the ones marked as expected.
struct LookView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("These have something unusual about them. That is not proof of a problem. Nothing here is blocked for you.").foregroundStyle(.secondary)
                Spacer()
                if !model.expected.isEmpty {
                    Menu("Marked as expected (\(model.expected.count))") {
                        ForEach(model.expected) { i in Button("Forget: \(i.app) to \(i.destination)") { model.forget(i.id) } }
                    }.fixedSize()
                }
            }
            .padding(.horizontal, 14).padding(.vertical, 8)
            Divider()
            if model.lookGroups.isEmpty && model.search.isEmpty {
                ContentUnavailableView("Nothing stands out", systemImage: "eye", description: Text("Connections appear here only when at least two unusual things come together, or a login is sent unencrypted."))
                    .frame(maxHeight: .infinity)
            } else { ConnectionList(groups: model.lookGroups, live: true) }
        }
    }
}

struct BlockSheet: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let request: BlockRequest
    @State private var accepted = false
    @State private var length = LengthPicker.Kind.forever
    @State private var onlyHere = false
    @State private var end = Date().addingTimeInterval(2 * 3600)

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Block \(request.target.description)?").font(.title3.weight(.semibold))
            Text(model.choice == .pihole ? "The Pi-hole stops answering for this name, for every device that uses it. Connections that are open now continue until they close."
                 : "This stops new connections from every app on this Mac. Connections that are open now continue until they close.")
            if model.choice == .lulu, case .name = request.target, !request.addresses.isEmpty {
                Text("It also blocks \(request.addresses.count) address\(request.addresses.count == 1 ? "" : "es") seen for this name, because browsers like Chrome show LuLu only an address.")
            }
            if model.choice == .lulu, !request.otherNames.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Label("These names use the same addresses and will stop working too:", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    ScrollView { Text(request.otherNames.joined(separator: "\n")).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                        .frame(maxHeight: 110)
                }
            }
            if let c = request.critical {
                VStack(alignment: .leading, spacing: 6) {
                    Label(c, systemImage: "exclamationmark.octagon.fill").foregroundStyle(.red)
                    Toggle("I understand and want to block it anyway", isOn: $accepted)
                }
            }
            LengthPicker(kind: $length, end: $end)
            if model.profiles.count > 1 { Toggle("Only in the profile “\(model.profile.name)”", isOn: $onlyHere) }
            if case .waiting(let why) = model.status { Label("Nothing is blocked yet. \(why)", systemImage: "hourglass").foregroundStyle(.secondary) }
            HStack {
                if model.choice == .lulu { Button("Open LuLu for one app only") { model.openLuLu(); dismiss() } }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(model.choice == .pihole ? "Block for all devices" : "Block for all apps") { model.block(request, length.length(end), onlyHere: onlyHere); dismiss() }.disabled(request.critical != nil && !accepted || length == .custom && end <= Date())
            }
        }
        .fixedSize(horizontal: false, vertical: true).padding(20).frame(width: 520)
    }
}

struct BlockedView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    Text("Blocker: \(model.choice.title)")
                    Button("Change…") { model.openSetup() }
                }
                switch model.choice {
                case .lulu:
                    statusBlock
                    Text("Each block covers every app on this Mac and applies to new connections. To block something for one app only, use LuLu's own rules.").foregroundStyle(.secondary)
                    Button("Open LuLu") { model.openLuLu() }.disabled(!model.lulu.installed)
                case .pihole:
                    plainStatus("The Pi-hole has these blocks")
                    Text("Each block covers every device that uses the Pi-hole. A device that already looked a name up can keep using it for a while.").foregroundStyle(.secondary)
                case .littlesnitch:
                    plainStatus("")
                    Button("Export rules…") { model.exportRules() }.disabled(model.entries.isEmpty)
                    Text("Little Snitch describes adding such a file as a rule group subscription, which needs an https address you host it at. Wherebound doesn't change anything in Little Snitch.").foregroundStyle(.secondary)
                case .viewOnly: plainStatus("")
                }
                if model.entries.isEmpty {
                    Text("No blocks yet. Select a connection and choose Block.").foregroundStyle(.secondary).padding(.vertical, 20)
                }
                ForEach(model.entries.reversed()) { e in entry(e) }
                if model.importedCount > 0 { Text("\(model.importedCount) lines imported from your earlier LuLu list are included too.").foregroundStyle(.secondary) }
            }
            .padding(20).frame(maxWidth: 760, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func entry(_ e: BlockEntry) -> some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 3) {
                Text(e.target.description).font(.headline).textSelection(.enabled)
                let here = e.applies(in: model.profile.id), on = here && model.status == .active
                Text(!here ? "Saved, not used in the profile “\(model.profile.name)”" : on ? (model.choice == .pihole ? "On the Pi-hole" : "Blocked by LuLu for new connections") : "Saved, not blocked yet")
                    .font(.callout).foregroundStyle(on ? .green : here ? .orange : .secondary)
                if let ids = e.profiles { Text("Only in: \(model.profiles.filter { ids.contains($0.id) }.map(\.name).joined(separator: ", "))").font(.callout).foregroundStyle(.secondary) }
                if e.isTimed {
                    Label(e.expires.map { "Ends \($0.formatted(date: Calendar.current.isDateInToday($0) ? .omitted : .abbreviated, time: .shortened))" } ?? "Ends when this Mac restarts", systemImage: "timer").font(.callout)
                        .help("Wherebound has to be open to end it. If it is closed then, the block ends the next time you open Wherebound.")
                }
                if !e.addresses.isEmpty { Text("Includes \(e.addresses.count) address\(e.addresses.count == 1 ? "" : "es")").font(.callout).foregroundStyle(.secondary).help(e.addresses.joined(separator: "\n")) }
                if model.choice == .lulu, let s = model.shared[e.target], !s.isEmpty {
                    Text("Also affects: \(s.prefix(6).joined(separator: ", "))\(s.count > 6 ? " and \(s.count - 6) more" : "")").font(.callout).foregroundStyle(.secondary)
                }
                if model.stillConnecting.contains(e.target) {
                    Label("A new connection still got through. Check LuLu.", systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.red)
                }
            }
            Spacer()
            Menu("Change length") {
                Button("Until I unblock it") { model.setLength(e, .forever) }
                Button("1 hour from now") { model.setLength(e, .hours(1)) }
                Button("Until tomorrow") { model.setLength(e, .tomorrow()) }
                Button("Until this Mac restarts") { model.setLength(e, .untilRestart()) }
            }.fixedSize()
            if model.profiles.count > 1 {
                Menu("Profiles") {
                    Button("All profiles") { model.setProfiles(e, nil) }
                    ForEach(model.profiles) { p in
                        let ids = e.profiles ?? []
                        if ids.contains(p.id) { if ids.count > 1 { Button("Remove from \(p.name)") { model.setProfiles(e, ids.filter { $0 != p.id }) } } }
                        else { Button(ids.isEmpty ? "Only in \(p.name)" : "Also in \(p.name)") { model.setProfiles(e, ids + [p.id]) } }
                    }
                }.fixedSize()
            }
            Button("Unblock") { model.unblock(e.target) }
        }
        .padding(.vertical, 6)
    }

    @ViewBuilder private func plainStatus(_ good: String) -> some View {
        switch model.status {
        case .active: Label(good, systemImage: "checkmark.shield.fill").font(.title3.weight(.semibold)).foregroundStyle(.green)
        case .waiting(let why): Label(why, systemImage: "hourglass").foregroundStyle(.orange)
        }
    }

    @ViewBuilder private var statusBlock: some View {
        switch model.status {
        case .active:
            Label("LuLu is running and using Wherebound's list", systemImage: "checkmark.shield.fill").font(.title3.weight(.semibold)).foregroundStyle(.green)
        case .waiting(let why):
            VStack(alignment: .leading, spacing: 10) {
                Label("Waiting for LuLu setup", systemImage: "hourglass").font(.title3.weight(.semibold)).foregroundStyle(.orange)
                Text(why)
                if model.lulu.hasOtherList, !model.lulu.uses(model.listFile) { otherList }
                Text("""
                1. Click the LuLu icon in the menu bar and choose Settings.
                2. Open the Lists tab and turn on the block list.
                3. Paste the path below into the text box and press Return. There is no Apply button: LuLu saves it by itself.
                4. Come back here. This page updates within about ten seconds.
                """)
                HStack {
                    Text(model.listFile.path).font(.callout.monospaced()).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                    Button("Copy path") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(model.listFile.path, forType: .string) }
                    Button("Check again") { model.refreshEngine() }
                }
            }
        }
    }

    private var otherList: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("LuLu already uses a block list: \(model.lulu.blockList)").textSelection(.enabled)
            if model.lulu.blockList.hasPrefix("http") {
                Text("LuLu can use only one block list. Yours is a web address, which Wherebound can't import, so switching would stop using it. Keep it unless you are sure.")
            } else {
                Text("LuLu can use only one block list. Import your lines first, or they will stop working when you switch.")
                Button("Import its lines") { model.importExistingList() }
            }
        }
    }
}
