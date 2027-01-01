// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import AppKit
@preconcurrency import WhereboundCore
import SwiftUI

@MainActor
final class SharingModel: ObservableObject {
    enum State: Equatable { case off, starting, on(port: Int, key: String) }
    @Published private(set) var state = State.off
    @Published private(set) var policy = SharingPolicy()
    @Published private(set) var log = SharingLog()
    @Published private(set) var browsers: [SharingBrowser] = []
    @Published private(set) var installed = true
    @Published var problem: String?
    private let proxy: SharingProxy?

    init(sample: Bool) {
        guard !sample else {
            proxy = nil
            state = .on(port: 0, key: ""); policy = Sample.sharing; log = Sample.sharingLog
            browsers = [.init(name: "Google Chrome", app: URL(fileURLWithPath: "/Applications/Google Chrome.app"))]
            return
        }
        let p = SharingProxy(folder: Paths.sharing)
        proxy = p
        policy = SharingPolicy.load(p.policyFile)
        p.onEvent = { [weak self] e in Task { @MainActor in self?.receive(e) } }
        p.onEnd = { [weak self] why in Task { @MainActor in self?.ended(why) } }
        look()
    }

    func look() {
        guard proxy != nil else { return }
        installed = SharingProxy.find() != nil
        browsers = SharingBrowser.find()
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
            .padding(20).frame(maxWidth: 820, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear { sharing.look() }
    }

    @ViewBuilder private var status: some View {
        switch sharing.state {
        case .off where !sharing.installed:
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
            Picker("When a site sends more than you allowed", selection: Binding(get: { sharing.policy.block }, set: { v in sharing.change { $0.block = v } })) {
                Text("Only show it").tag(false)
                Text("Block it").tag(true)
            }.pickerStyle(.segmented).fixedSize()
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
                        Text("\(r.kind.title) · \(r.reason)").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(r.result).foregroundStyle(tint(r.action))
                    Text("\(r.count)×").monospacedDigit().foregroundStyle(.secondary).frame(width: 52, alignment: .trailing)
                }.accessibilityElement(children: .combine)
            }
            if sharing.log.unknown > 0 {
                Text("\(sharing.log.unknown) more requests went to listed companies without saying which page sent them. They were let through.").font(.callout).foregroundStyle(.secondary)
            }
        }
    }
    private func tint(_ a: SharingEvent.Action) -> Color {
        switch a { case .blocked, .cleaned: .green; case .over, .details: .orange; case .allowed, .unread: .secondary }
    }
}
