// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import WhereboundCore
import SwiftUI

extension AppModel {
    var blockingSummary: String {
        switch (choice, status) {
        case (.viewOnly, _): "View only"
        case (.littlesnitch, _): "Blocks are saved for export only"
        case (.lulu, .active): "LuLu is using your block list"
        case (.pihole, .active): "The Pi-hole has your blocks"
        default: "Blocking: waiting for \(choice.title)"
        }
    }
}

/// Shown once at the first start, and again from Settings or the Blocked page.
struct SetupView: View {
    @EnvironmentObject var model: AppModel
    @State private var picked: BlockerChoice?
    @State private var piHoleReady = false

    private var choices: [BlockerChoice] {
        BlockerChoice.allCases.filter { c in c == .viewOnly || c == .pihole || c == model.choice && c != .lulu || model.found.contains { $0.choice == c } }
    }
    private var unsupported: [FoundBlocker] { model.found.filter { $0.choice == nil } }
    private var current: BlockerChoice { picked ?? (choices.contains(model.choice) ? model.choice : .viewOnly) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("How should Wherebound block?").font(.title2.weight(.semibold))
            Text("Wherebound shows connections by itself. To stop one, it works with a blocker you already have. You can change this later in Settings.").foregroundStyle(.secondary)
            if !model.found.contains(where: { $0.choice == .lulu }) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(model.found.contains { $0.choice != nil } ? "LuLu would work best and isn't installed." : "No blocker was found that Wherebound can work with. LuLu is a good choice: free, open source and made for this.")
                    Link("Get LuLu from objective-see.org", destination: URL(string: "https://objective-see.org/products/lulu.html")!)
                    Text("Install it, then choose Look again.").font(.callout).foregroundStyle(.secondary)
                }
                .padding(12).frame(maxWidth: .infinity, alignment: .leading).background(.blue.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
            }
            VStack(alignment: .leading, spacing: 10) {
                ForEach(choices) { c in
                    Button { picked = c } label: {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: current == c ? "largecircle.fill.circle" : "circle").foregroundStyle(current == c ? Color.accentColor : .secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(c.title).font(.headline)
                                    if let f = model.found.first(where: { $0.choice == c }) { Text(f.state).font(.caption).foregroundStyle(.secondary) }
                                }
                                Text(c.explanation).font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.leading).fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer(minLength: 0)
                        }.contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).accessibilityAddTraits(current == c ? [.isSelected] : [])
                }
            }
            if current == .pihole { PiHoleForm(ready: $piHoleReady) }
            if !unsupported.isEmpty {
                Text("Also found: \(unsupported.map { "\($0.name) (\($0.state))" }.joined(separator: ", ")). Wherebound knows no supported way to add blocks to \(unsupported.count == 1 ? "it" : "them").")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if model.choice != current, !model.entries.isEmpty {
                Text("Wherebound keeps your saved blocks (\(model.entries.count)). \(model.choice.title) stops enforcing them when you switch.").font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("Look again") { model.openSetup() }
                Spacer()
                Button("Later", role: .cancel) { model.showSetup = false }.keyboardShortcut(.cancelAction)
                Button("Use \(current == .viewOnly ? "view only" : current.title)") { model.choose(current) }
                    .keyboardShortcut(.defaultAction).disabled(model.switching || current == .pihole && !piHoleReady)
            }
        }
        .fixedSize(horizontal: false, vertical: true).padding(22).frame(width: 560)
    }
}

/// The address and app password are typed by the user and tested before they are kept.
struct PiHoleForm: View {
    @Binding var ready: Bool
    @State private var settings = AppModel.piHoleSettings ?? .init(address: "https://pi.hole")
    @State private var password = ""
    @State private var note: String?
    @State private var busy = false
    @State private var fingerprint: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                TextField("Address", text: $settings.address).onChange(of: settings.address) { ready = false; fingerprint = nil; settings.fingerprint = nil }
                Button("Look for it") { look() }.help("Asks pi.hole and this Mac's DNS servers whether they are a Pi-hole. Sends no password.")
            }
            SecureField("App password", text: $password).onChange(of: password) { ready = false }
            Text("Create an app password in the Pi-hole's web settings. Wherebound keeps it in your keychain. It adds and removes only its own entries.").font(.caption).foregroundStyle(.secondary)
            if settings.address.lowercased().hasPrefix("http://") {
                Toggle("Use it without encryption. Others on my network could read the password.", isOn: $settings.allowHTTP).onChange(of: settings.allowHTTP) { ready = false }
            }
            if let fingerprint {
                Text("This Pi-hole made its own certificate. Trust it only if this fingerprint matches the one on the Pi-hole:").font(.callout).fixedSize(horizontal: false, vertical: true)
                Text(fingerprint).font(.caption.monospaced()).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                Button("Trust this certificate") { settings.fingerprint = fingerprint; self.fingerprint = nil; test() }
            }
            HStack {
                Button("Test connection") { test() }.disabled(busy || password.isEmpty)
                if busy { ProgressView().controlSize(.small) }
                if let note { Text(note).font(.callout).fixedSize(horizontal: false, vertical: true) }
            }
        }
        .padding(12).background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
    }

    private func look() {
        busy = true; note = nil
        Task {
            if let a = await Detector.findPiHole() { settings.address = a; note = "Found one at \(a)." } else { note = "No Pi-hole answered." }
            busy = false
        }
    }

    private func test() {
        busy = true; note = nil
        let s = settings, p = password
        Task {
            defer { busy = false }
            do {
                let c = try PiHoleClient(s)
                defer { c.close() }
                try await c.check(password: p)
                try Keychain.set(p, for: "pihole")
                UserDefaults.standard.set(try JSONEncoder().encode(s), forKey: "pihole")
                ready = true; note = "Connected."
            } catch PiHoleClient.Failure.certificate(let f) { fingerprint = f } catch { note = error.localizedDescription }
        }
    }
}

/// Says what will happen before macOS asks for the password.
struct AdminSheet: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Show administrator details?", systemImage: "lock.shield").font(.title3.weight(.semibold))
            Text("macOS hides the working folder and open files of programs run by the system or other users. A small helper can read them for Wherebound.")
            VStack(alignment: .leading, spacing: 6) {
                Text("• macOS asks for an administrator password. Wherebound never sees it.")
                Text("• The helper only reads, and only these details. It can't change files, use the network or start programs.")
                Text("• It stops when you quit Wherebound, after 15 minutes without use, or when you choose Stop administrator access.")
                Text(AdminSession.isInstalled ? "• The helper is already installed." : "• It is copied to /Library/PrivilegedHelperTools. You can remove it in Settings.")
            }.foregroundStyle(.secondary)
            Text("Nothing else in Wherebound needs this.")
            HStack {
                Spacer()
                Button("Not now", role: .cancel) { model.askAdmin = false }.keyboardShortcut(.cancelAction)
                Button("Continue") { model.askAdmin = false; model.startAdmin() }.keyboardShortcut(.defaultAction)
            }
        }
        .fixedSize(horizontal: false, vertical: true).padding(20).frame(width: 500)
    }
}

@MainActor func showMain() { NSApp.windows.first { $0.identifier?.rawValue.hasPrefix("main") == true }?.makeKeyAndOrderFront(nil) }

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @AppStorage("explainAllowed") private var allowed = false
    var body: some View {
        Form {
            Section("Blocking") {
                LabeledContent("Blocker", value: model.choice.title)
                Button("Change…") { showMain(); model.openSetup() }
            }
            HistorySettings()
            AlertSettingsView()
            StageTwoSettings()
            Section("Administrator access") {
                LabeledContent("Status", value: model.adminOn ? "On" : "Off")
                if model.adminOn { Button("Stop administrator access") { model.stopAdmin() } }
                if AdminSession.isInstalled { Button("Remove the helper…") { model.uninstallHelper() } }
                Text("Starts only from “Show administrator details” on a connection.").font(.caption).foregroundStyle(.secondary)
            }
            Section("Local AI") {
                Toggle("Use a local AI model for Explain", isOn: $allowed)
                Text("Only through Ollama on this Mac, and only when you click Explain.").font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped).frame(width: 500, height: 680)
    }
}
