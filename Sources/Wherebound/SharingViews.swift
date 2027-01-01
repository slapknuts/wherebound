// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import AppKit
@preconcurrency import WhereboundCore
import SwiftUI
import UniformTypeIdentifiers

@MainActor
final class SharingModel: ObservableObject {
    enum State: Equatable { case off, starting, on(port: Int, key: String) }
    @Published private(set) var state = State.off
    @Published private(set) var policy = SharingPolicy()
    @Published private(set) var log = SharingLog()
    @Published private(set) var browsers: [SharingBrowser] = []
    @Published private(set) var installed = true
    /// Whether the user has trusted the certificate for looking inside app connections.
    @Published private(set) var certificate = false
    @Published var problem: String?
    private let proxy: SharingProxy?
    /// Mac apps run through a second mitmproxy, so that one can fail or stop without the other.
    private let appProxy: SharingProxy?
    @Published private(set) var appState = State.off
    @Published private(set) var appLog = SharingLog()
    @Published var appProblem: String?
    @Published var showApps = CommandLine.arguments.contains("--apps")
    private var startAgain = false

    init(sample: Bool) {
        guard !sample else {
            proxy = nil; appProxy = nil
            appLog = Sample.appLog; appState = .on(port: 0, key: "")
            state = .on(port: 0, key: ""); policy = Sample.sharing; log = Sample.sharingLog
            browsers = [.init(name: "Google Chrome", app: URL(fileURLWithPath: "/Applications/Google Chrome.app"))]
            return
        }
        let p = SharingProxy(folder: Paths.sharing), a = SharingProxy(folder: Paths.sharing, part: .apps)
        proxy = p; appProxy = a
        policy = SharingPolicy.load(p.policyFile)
        p.onEvent = { [weak self] e in Task { @MainActor in self?.receive(e) } }
        p.onEnd = { [weak self] why in Task { @MainActor in self?.ended(why) } }
        a.onEvent = { [weak self] e in Task { @MainActor in self?.receiveApp(e) } }
        a.onEnd = { [weak self] why in Task { @MainActor in self?.appsEnded(why) } }
        look()
    }

    func look() {
        guard proxy != nil else { return }
        installed = SharingProxy.find() != nil
        browsers = SharingBrowser.find()
        certificate = SharingCertificate.isTrusted(in: Paths.sharing)
    }

    func change(_ edit: (inout SharingPolicy) -> Void) {
        var next = policy
        edit(&next)
        guard let proxy else { policy = next; return }
        // What the filter reads must be saved before the window says it applies.
        do { try SharingProxy.prepare(Paths.sharing); try next.save(proxy.policyFile); policy = next } catch { problem = "The change was not saved: \(error.localizedDescription)" }
    }

    /// Only ever called from the button.
    func start() {
        guard let proxy, state == .off else { return }
        look()
        guard let program = SharingProxy.find() else { return }
        change { _ in }
        problem = nil; log = SharingLog(); state = .starting
        do { try proxy.start(program, port: UserDefaults.standard.integer(forKey: "sharingPort")) } catch { state = .off; problem = error.localizedDescription }
    }
    func stop() { proxy?.stop(); state = .off }
    func stopAll() { stop(); stopApps() }
    var isOn: Bool { state != .off || appState != .off }

    // MARK: Mac apps

    /// Only ever called from the button, or to take up a changed list of apps while on.
    func startApps() {
        guard let appProxy, appState == .off else { return }
        look()
        guard let program = SharingProxy.find() else { return }
        change { _ in }
        appProblem = nil; appState = .starting
        do { try appProxy.start(program, apps: policy.apps) } catch { appState = .off; appProblem = error.localizedDescription }
    }
    func stopApps() { startAgain = false; appProxy?.stop(); appState = .off }

    func add(_ app: AppIdentity) {
        guard let a = SharingApp(app) else { appProblem = "\(app.name) can't be captured by its path."; return }
        if !policy.apps.contains(where: { $0.path == a.path }) { change { $0.apps.append(a) }; listChanged() }
    }
    func remove(_ app: SharingApp) { change { $0.apps.removeAll { $0.id == app.id } }; listChanged() }
    func edit(_ app: SharingApp, _ edit: (inout SharingApp) -> Void) {
        change { p in if let i = p.apps.firstIndex(where: { $0.id == app.id }) { edit(&p.apps[i]) } }
    }
    /// Rules apply at once. Which apps are captured is fixed when mitmproxy starts.
    private func listChanged() {
        guard let appProxy, appState != .off else { return }
        startAgain = !policy.apps.isEmpty
        appProxy.stop()
        appState = startAgain ? .starting : .off
    }
    private func receiveApp(_ e: SharingEvent) {
        switch e.event {
        case .ready: if appState == .starting { appState = .on(port: 0, key: "") }
        case .problem: appProblem = e.text
        default: appLog.add(e)
        }
    }
    private func appsEnded(_ why: String?) {
        if let why { appState = .off; appProblem = why; startAgain = false; return }
        if startAgain { startAgain = false; appState = .off; startApps() }
    }

    func open(_ b: SharingBrowser) {
        guard proxy != nil, case .on(let port, let key) = state else { return }
        let c = NSWorkspace.OpenConfiguration()
        c.createsNewApplicationInstance = true
        c.arguments = b.arguments(port: port, key: key, folder: Paths.sharing.appendingPathComponent("browser"))
        NSWorkspace.shared.openApplication(at: b.app, configuration: c) { _, e in
            guard let why = e?.localizedDescription else { return }
            Task { @MainActor in self.problem = "\(b.name) did not open: \(why)" }
        }
    }

    private func receive(_ e: SharingEvent) {
        switch e.event {
        case .ready:
            guard state == .starting, let port = e.port, let key = e.key else { return }
            UserDefaults.standard.set(port, forKey: "sharingPort")
            state = .on(port: port, key: key)
        case .problem: problem = e.text
        default: log.add(e)
        }
    }
    private func ended(_ why: String?) {
        guard let why else { return } // stopped here on purpose
        state = .off; problem = why
    }
}

struct SharingView: View {
    @ObservedObject var sharing: SharingModel
    @State private var typed = ""
    @State private var badName = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Picker("Show", selection: $sharing.showApps) {
                    Text("Websites").tag(false)
                    Text("Mac apps").tag(true)
                }.pickerStyle(.segmented).labelsHidden().fixedSize()
                if sharing.showApps { AppSharingView(sharing: sharing) } else { websites }
            }
            .padding(20).frame(maxWidth: 820, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear { sharing.look() }
    }

    private var websites: some View {
            VStack(alignment: .leading, spacing: 18) {
                Text("Holds websites to the privacy choice you made on them, such as “Only necessary”. It works in a separate browser window, through mitmproxy on this Mac.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                status
                if let p = sharing.problem { Label(p, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
                Divider()
                rules
                Divider()
                sites
                Divider()
                results
            }
    }

    @ViewBuilder private var status: some View {
        switch sharing.state {
        case .off where !sharing.installed: NeedsMitmproxy(sharing: sharing)
        case .off: Button("Start") { sharing.start() }.controlSize(.large).buttonStyle(.borderedProminent).disabled(sharing.policy.sites.isEmpty).help("Add a site first")
        case .starting: HStack { ProgressView().controlSize(.small); Text("Starting mitmproxy…"); Button("Stop") { sharing.stop() } }
        case .on:
            HStack {
                Label(sharing.policy.block ? "On, and blocking" : "On, watching only", systemImage: sharing.policy.block ? "checkmark.shield.fill" : "eye")
                    .font(.title3.weight(.semibold)).foregroundStyle(sharing.policy.block ? .green : .blue)
                Spacer()
                ForEach(sharing.browsers) { b in Button("Open protected \(b.name)") { sharing.open(b) } }
                Button("Stop") { sharing.stop() }.help("The protected browser window then has no internet connection. Your normal browser is not affected.")
            }
            if sharing.browsers.isEmpty { Text("This needs Google Chrome, Brave, Microsoft Edge, Vivaldi or Chromium in your Applications folder.").foregroundStyle(.orange) }
        }
    }

    private var rules: some View {
        VStack(alignment: .leading, spacing: 8) {
            BlockPicker(sharing: sharing)
            Toggle("Take email addresses, phone numbers, names and postal addresses out of what you do allow", isOn: Binding(get: { sharing.policy.personal }, set: { v in sharing.change { $0.personal = v } }))
            Text("Finds them by the names and formats trackers commonly use, so it can miss some. With “Only show it”, nothing is taken out.").font(.caption).foregroundStyle(.secondary)
        }
    }

    private var sites: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Sites").font(.headline)
            HStack {
                TextField("example.com", text: $typed).frame(width: 260).onSubmit(add).onChange(of: typed) { badName = false }
                Button("Add") { add() }.disabled(typed.isEmpty)
                if badName { Text("That is not a website name.").foregroundStyle(.orange) }
            }
            Text("In the protected window, mitmproxy decrypts these sites and the listed advertising and analytics companies on this Mac. That includes anything you type there, so leave out your bank, health and password sites. Everything else passes through still encrypted.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ForEach(sharing.policy.sites.keys.sorted(), id: \.self) { name in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(name).fontWeight(.medium)
                        if sharing.policy.sites[name]?.allow == nil { Text(seen(name)).font(.caption).foregroundStyle(.secondary) }
                    }
                    Spacer()
                    Picker("Allow on \(name)", selection: Binding(get: { sharing.policy.sites[name]?.allow.map(Set.init) }, set: { v in sharing.change { $0.sites[name] = SharingSite(allow: v.map { SharingKind.allCases.filter($0.contains) }) } })) {
                        Text("Follow my choice on the site").tag(Set<SharingKind>?.none)
                        Divider()
                        Text("Only necessary").tag(Set<SharingKind>?.some([]))
                        Text("Necessary and analytics").tag(Set<SharingKind>?.some([.analytics]))
                        Text("Necessary and advertising").tag(Set<SharingKind>?.some([.ads]))
                        Text("Everything").tag(Set<SharingKind>?.some([.ads, .analytics]))
                    }.labelsHidden().fixedSize()
                    Button { sharing.change { $0.sites[name] = nil } } label: { Image(systemName: "trash") }.buttonStyle(.borderless).accessibilityLabel("Remove \(name)")
                }
            }
        }
    }

    private func seen(_ name: String) -> String {
        guard let c = sharing.log.choices[name] else { return "No choice seen yet. Until then only necessary is allowed." }
        return "Your choice there: " + (c.isEmpty ? "only necessary" : "necessary, " + c.map { $0.title.lowercased() }.joined(separator: ", "))
    }
    private func add() {
        guard let s = SharingPolicy.site(typed) else { badName = true; return }
        if sharing.policy.sites[s] == nil { sharing.change { $0.sites[s] = SharingSite() } }
        typed = ""
    }

    private var results: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("What the sites tried to send").font(.headline)
            if sharing.log.rows.isEmpty { Text("Nothing yet. This list is kept in memory only and starts again each time you click Start.").foregroundStyle(.secondary) }
            ForEach(sharing.log.rows.sorted { ($0.site, $1.last) < ($1.site, $0.last) }) { r in
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(r.site) → \(r.company)")
                        Text([r.kind?.title, r.reason].compactMap { $0 }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(r.result).foregroundStyle(resultColor(r.action))
                    Text("\(r.count)×").monospacedDigit().foregroundStyle(.secondary).frame(width: 52, alignment: .trailing)
                }.accessibilityElement(children: .combine)
            }
            if sharing.log.unknown > 0 {
                Text("\(sharing.log.unknown) more requests went to listed companies without saying which page sent them. They were let through.").font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}

private func resultColor(_ a: SharingEvent.Action) -> Color {
    switch a { case .blocked, .cleaned: .green; case .over, .details: .orange; case .allowed, .unread: .secondary }
}

struct NeedsMitmproxy: View {
    @ObservedObject var sharing: SharingModel
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("mitmproxy is not installed", systemImage: "shippingbox").font(.title3.weight(.semibold))
            Text("It is free and open source. With Homebrew, run this in Terminal. Wherebound never installs it for you.")
            HStack {
                Text("brew install mitmproxy").font(.callout.monospaced()).textSelection(.enabled)
                Button("Copy") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString("brew install mitmproxy", forType: .string) }
                Button("Check again") { sharing.look() }
                Link("mitmproxy.org", destination: URL(string: "https://mitmproxy.org")!)
            }
        }
    }
}

struct BlockPicker: View {
    @ObservedObject var sharing: SharingModel
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
        Picker("When something goes beyond what you allowed", selection: Binding(get: { sharing.policy.block }, set: { v in sharing.change { $0.block = v } })) {
            Text("Only show it").tag(false)
            Text("Block it").tag(true)
        }.pickerStyle(.segmented).fixedSize()
        Text("One setting for both websites and Mac apps.").font(.caption).foregroundStyle(.secondary)
        }
    }
}

/// Rules for Mac apps. They go by the destination's name, so nothing is decrypted and no certificate is needed.
struct AppSharingView: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject var sharing: SharingModel

    /// Apps seen connecting since Wherebound opened.
    private var seen: [AppIdentity] {
        let added = Set(sharing.policy.apps.map(\.path))
        var byPath: [String: AppIdentity] = [:]
        for c in model.shown.live + model.shown.history where !c.isLocal {
            if let a = SharingApp(c.app), !added.contains(a.path) { byPath[a.path] = c.app }
        }
        return byPath.values.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Mac apps keep no privacy choice that Wherebound can read, so you set here what each app may send. mitmproxy sees where the app connects, and decrypts nothing unless you set up a certificate for that.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            status
            if let p = sharing.appProblem { Label(p, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
            Divider()
            BlockPicker(sharing: sharing)
            HStack {
                Menu("Add an app") {
                    ForEach(seen, id: \.self) { a in Button(a.name) { sharing.add(a) } }
                    if !seen.isEmpty { Divider() }
                    Button("Choose from Applications…") { choose() }
                }.fixedSize()
                Text("Blocking can break sign-in or other features of an app. Watch it first.").font(.caption).foregroundStyle(.secondary)
            }
            ForEach(sharing.policy.apps) { a in Divider(); rule(a) }
        }
    }

    @ViewBuilder private var status: some View {
        switch sharing.appState {
        case .off where !sharing.installed: NeedsMitmproxy(sharing: sharing)
        case .off:
            VStack(alignment: .leading, spacing: 6) {
                Button("Start") { sharing.startApps() }.controlSize(.large).buttonStyle(.borderedProminent).disabled(sharing.policy.apps.isEmpty)
                Text("The first time, macOS asks you to allow mitmproxy's network extension in System Settings. Then click Start again.").font(.caption).foregroundStyle(.secondary)
            }
        case .starting: HStack { ProgressView().controlSize(.small); Text("Starting mitmproxy. macOS may ask you to allow “Mitmproxy Redirector”."); Button("Stop") { sharing.stopApps() } }
        case .on:
            HStack {
                Label(sharing.policy.block ? "On, and blocking" : "On, watching only", systemImage: sharing.policy.block ? "checkmark.shield.fill" : "eye")
                    .font(.title3.weight(.semibold)).foregroundStyle(sharing.policy.block ? .green : .blue)
                Spacer()
                Button("Stop") { sharing.stopApps() }.help("The apps then connect directly again, without these rules.")
            }
        }
    }

    private func rule(_ a: SharingApp) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(a.name).font(.headline).help(a.path)
                Spacer()
                Picker("Allow for \(a.name)", selection: Binding(get: { Set(a.allow) }, set: { v in sharing.edit(a) { $0.allow = SharingKind.allCases.filter(v.contains) } })) {
                    Text("Only necessary").tag(Set<SharingKind>())
                    Text("Necessary and analytics").tag(Set<SharingKind>([.analytics]))
                    Text("Necessary and advertising").tag(Set<SharingKind>([.ads]))
                    Text("Everything").tag(Set<SharingKind>([.ads, .analytics]))
                }.labelsHidden().fixedSize()
                Button { sharing.remove(a) } label: { Image(systemName: "trash") }.buttonStyle(.borderless).accessibilityLabel("Remove \(a.name)")
            }
            Toggle("Also look inside what it sends to listed companies, to take personal details out", isOn: Binding(get: { a.inspect }, set: { v in sharing.edit(a) { $0.inspect = v } }))
                .disabled(!sharing.certificate)
            if !sharing.certificate { Text("Off. This needs a certificate that is trusted on this Mac, and none is.").font(.caption).foregroundStyle(.secondary) }
            if let d = sharing.appLog.declined[a.name], !d.isEmpty { Text("Does not accept the certificate, so left encrypted: \(d.sorted().joined(separator: ", "))").font(.caption).foregroundStyle(.secondary) }
            let rows = sharing.appLog.rows.filter { $0.site == a.name }.sorted { ($0.company, $1.last) < ($1.company, $0.last) }
            if rows.isEmpty { Text("No connections seen yet.").font(.callout).foregroundStyle(.secondary) }
            ForEach(rows) { r in
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(r.company)
                        Text([r.kind?.title, r.reason].compactMap { $0 }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(r.result).foregroundStyle(resultColor(r.action))
                    Text("\(r.count)×").monospacedDigit().foregroundStyle(.secondary).frame(width: 52, alignment: .trailing)
                }
            }
            let places = Set(rows.map(\.company)).union(a.places.keys).sorted()
            if !places.isEmpty {
                DisclosureGroup("Decide for single destinations") {
                    ForEach(places, id: \.self) { p in
                        HStack {
                            Text(p)
                            Spacer()
                            Picker(p, selection: Binding(get: { a.places[p] }, set: { v in sharing.edit(a) { $0.places[p] = v } })) {
                                Text("Use the rule above").tag(Bool?.none)
                                Text("Always allow").tag(Bool?.some(true))
                                Text("Never allow").tag(Bool?.some(false))
                            }.labelsHidden().fixedSize()
                        }
                    }
                }
            }
        }
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications"); panel.allowedContentTypes = [.application]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        sharing.add(AppIdentity(name: url.deletingPathExtension().lastPathComponent, bundlePath: url.path, executablePath: nil))
    }
}
