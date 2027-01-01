// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import WhereboundCore
import SwiftUI

/// Who signed the program, and a clear word when that changed.
struct SignatureFields: View {
    @EnvironmentObject var model: AppModel
    let c: Connection
    private var path: String? { c.process?.path ?? c.app.executablePath }
    var body: some View {
        if let s = c.signing { field("Program signed by", s.text) }
        if let s = c.signature, case .developer = s.signing {
            field("Checked by Apple (notarized)", s.notarized ? "Yes" : "Not confirmed on this Mac")
        }
        if let change = c.signerChange {
            VStack(alignment: .leading, spacing: 4) {
                Label("Signed by someone else than before", systemImage: "signature").foregroundStyle(.orange)
                Text(change).font(.callout).fixedSize(horizontal: false, vertical: true)
                Text("This is normal when an app is sold or installed another way. Otherwise check where this copy came from.").font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if let path, model.acceptedSigners.contains(path) { Text("You accepted the new signer.").font(.caption).foregroundStyle(.secondary) }
                else { Button("Accept the new signer") { model.acceptSigner(c) }.controlSize(.small) }
            }
        }
    }
}

struct ReportView: View {
    @EnvironmentObject var model: AppModel
    @State private var week = 0
    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 16) {
                Picker("Week", selection: $week) { Text("Last 7 days").tag(0); Text("The 7 days before").tag(1) }.fixedSize()
                Spacer()
                Button("Export…") { model.exportReport() }.disabled(model.report?.isEmpty ?? true).help("Saves the report as a text file. Nothing is saved or sent unless you do this.")
            }.padding(.horizontal, 14).padding(.vertical, 8)
            Divider()
            if let r = model.report, !r.isEmpty { content(r) } else {
                ContentUnavailableView("Nothing saved for this week", systemImage: "chart.bar.doc.horizontal", description: Text("The report is made on this Mac from saved history.")).frame(maxHeight: .infinity)
            }
        }
        .task(id: week) { await model.loadReport(weeksAgo: week) }
    }

    private func content(_ r: PrivacyReport) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("\(r.from.formatted(date: .abbreviated, time: .omitted)) to \(r.to.formatted(date: .abbreviated, time: .omitted))").font(.title2.weight(.semibold))
                    Text("\(r.apps) apps contacted \(r.sites) sites. \(bytes(r.received)) received, \(bytes(r.sent)) sent.").foregroundStyle(.secondary)
                }
                section("Ads and analytics", "Nothing recognised.", r.trackers) { "\($0.amount.formatted()) connection\($0.amount == 1 ? "" : "s")" }
                section("Biggest uploads", "Nothing over 1 MB.", r.uploads) { bytes($0.amount) }
                section("New destinations: \(r.newCount)", "None.", r.new, note: r.firstWeek ? "Saved history began in this week, so most places count as new." : nil) { "\($0.amount) new" }
                section("Was worth a look", "Nothing stood out.", r.look) { "\($0.amount.formatted()) connection\($0.amount == 1 ? "" : "s")" }
                Text("Purposes are judged by fixed rules, so some trackers are missing and some labels may be wrong.").font(.caption).foregroundStyle(.secondary)
            }
            .padding(20).frame(maxWidth: 760, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func section(_ title: String, _ none: String, _ lines: [PrivacyReport.Line], note: String? = nil, _ amount: @escaping (PrivacyReport.Line) -> String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline)
            if let note { Text(note).font(.callout).foregroundStyle(.secondary) }
            if lines.isEmpty { Text(none).foregroundStyle(.secondary) }
            ForEach(lines) { l in
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(l.title).lineLimit(1).truncationMode(.middle).frame(width: 220, alignment: .leading).help(l.title)
                    Text(l.detail).foregroundStyle(.secondary).lineLimit(2).frame(maxWidth: .infinity, alignment: .leading).help(l.detail)
                    Text(amount(l)).monospacedDigit().frame(width: 120, alignment: .trailing)
                }.textSelection(.enabled)
                Divider()
            }
        }
    }
    private func bytes(_ n: Int64) -> String { size(UInt64(max(0, n))) }
}

/// Always in the status bar, so the active profile is never a surprise.
struct ProfileMenu: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Menu {
            ForEach(model.profiles) { p in Button { model.useProfile(p.id) } label: { if p.id == model.profile.id { Label(p.name, systemImage: "checkmark") } else { Text(p.name) } } }
            Divider()
            Button("Edit profiles…") { model.showProfiles = true }
        } label: { Text("Profile: \(model.profile.name)") }
            .menuStyle(.borderlessButton).fixedSize().help("Each profile has its own blocks and alert level")
    }
}

struct ProfilesSheet: View {
    @EnvironmentObject var model: AppModel
    @State private var name = ""
    private func applying(_ p: Profile) -> Int { model.entries.filter { $0.applies(in: p.id) }.count }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Profiles").font(.title2.weight(.semibold))
            Text("Each profile can have its own blocks and alert level, for example Home and Public Wi-Fi. Switching never deletes a block.").foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ForEach(model.profiles) { p in row(p); Divider() }
            HStack {
                TextField("New profile name", text: $name).onSubmit(add)
                Button("Add", action: add).disabled(clean.isEmpty)
            }
            Text("Wherebound recognises a linked network by its router, without asking for your location. It saves only a scrambled code for it. On a network it doesn't know, it asks and keeps the current profile.").font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack { Spacer(); Button("Done") { model.showProfiles = false }.keyboardShortcut(.defaultAction) }
        }
        .padding(22).frame(width: 600)
    }

    private var clean: String { String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(40)) }
    private func add() {
        guard !clean.isEmpty else { return }
        model.save(Profile(name: clean)); name = ""
    }

    private func row(_ p: Profile) -> some View {
        let active = p.id == model.profile.id, only = model.blocksOnly(in: p)
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(p.name).font(.headline)
                if active { Text("In use").font(.caption).padding(.horizontal, 6).padding(.vertical, 1).background(.green.opacity(0.18), in: Capsule()) }
                Text("\(applying(p)) block\(applying(p) == 1 ? "" : "s")").font(.callout).foregroundStyle(.secondary)
                Spacer()
                if !active { Button("Use") { model.useProfile(p.id) } }
                Button("Remove") { model.remove(p) }.disabled(active || only > 0)
                    .help(active ? "The profile in use can't be removed" : only > 0 ? "\(only) of its blocks are in no other profile. Move or unblock them first." : "Remove this profile")
            }
            HStack {
                Picker("Alerts", selection: Binding(get: { p.alerts }, set: { v in var q = p; q.alerts = v; model.save(q) })) { ForEach(AlertLevel.allCases) { Text($0.title).tag($0) } }.fixedSize()
                Spacer()
                if p.networks.isEmpty { Text("No networks linked").font(.callout).foregroundStyle(.secondary) } else {
                    Text("\(p.networks.count) network\(p.networks.count == 1 ? "" : "s") linked").font(.callout).foregroundStyle(.secondary)
                    Button("Unlink") { model.unlinkNetworks(p) }.controlSize(.small)
                }
                Button("Link this network") { model.linkCurrentNetwork(to: p.id) }.controlSize(.small)
            }
        }
    }
}

/// Shows exactly what would be sent before anything is turned on.
struct AegidaSheet: View {
    @EnvironmentObject var model: AppModel
    @State private var settings = AppModel.aegidaSettings ?? .init(address: "")
    @State private var code = ""
    @State private var note: String?
    @State private var busy = false
    @State private var fingerprint: String?

    var body: some View {
        let preview = model.aegidaPreview()
        VStack(alignment: .leading, spacing: 12) {
            Text("Send “worth a look” items to Aegida?").font(.title2.weight(.semibold))
            Text("Aegida is a separate security console. If you run one, Wherebound can report odd connections to it. Nothing else is sent, and the console can't control Wherebound.").foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Text(preview.real ? "This would be sent now:" : "Nothing is worth a look right now. A made-up example of what would be sent:").font(.callout)
            ScrollView { Text(verbatim: preview.text).font(.caption.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(8) }
                .frame(height: 200).background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 6))
            TextField("Console address for agents, such as https://console.example:8766", text: $settings.address).onChange(of: settings.address) { fingerprint = nil; settings.fingerprint = nil }
            TextField("Name shown in the console", text: $settings.name)
            SecureField("One-time enrollment code from the console", text: $code)
            if let fingerprint {
                Text("The console made its own certificate. Trust it only if this fingerprint matches the one the console shows:").font(.callout).fixedSize(horizontal: false, vertical: true)
                Text(fingerprint.replacingOccurrences(of: ":", with: "").lowercased()).font(.caption.monospaced()).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                Button("Trust this certificate") { settings.fingerprint = fingerprint; self.fingerprint = nil; connect() }
            }
            if let note { Text(note).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Text("The console's key is kept in your keychain.").font(.caption).foregroundStyle(.secondary)
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Button("Cancel", role: .cancel) { model.showAegida = false }.keyboardShortcut(.cancelAction)
                Button("Connect and send") { connect() }.keyboardShortcut(.defaultAction).disabled(busy || settings.address.isEmpty || settings.name.isEmpty || code.isEmpty || fingerprint != nil)
            }
        }
        .padding(22).frame(width: 600)
    }

    private func connect() {
        busy = true; note = nil
        Task {
            defer { busy = false }
            do { try await model.connectAegida(settings, code: code); model.showAegida = false } catch AegidaLink.Failure.certificate(let f) { fingerprint = f } catch { note = error.localizedDescription }
        }
    }
}

struct StageTwoSettings: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Section("Profiles") {
            LabeledContent("In use", value: model.profile.name)
            Button("Edit profiles…") { showMain(); model.showProfiles = true }
        }
        Section("Aegida") {
            LabeledContent("Status", value: model.aegidaState)
            if model.aegidaOn { Button("Disconnect") { model.disconnectAegida() } } else { Button("Connect…") { showMain(); model.showAegida = true } }
            Text(model.aegidaOn ? "Disconnecting deletes the key here. Remove the agent in the console too." : "Optional. Shows what would be sent before you turn it on.").font(.caption).foregroundStyle(.secondary)
        }
    }
}
