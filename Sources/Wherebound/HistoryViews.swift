// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import WhereboundCore
import ServiceManagement
import SwiftUI
import UserNotifications

/// Sends macOS notifications. Asks for permission only when the user turns alerts on.
@MainActor
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    var onOpen: ((String) -> Void)?
    /// Missing when the program runs outside an app bundle.
    private lazy var center: UNUserNotificationCenter? = Bundle.main.bundleIdentifier == nil ? nil : .current()

    func ask() async -> Bool { (try? await center?.requestAuthorization(options: [.alert])) ?? false }

    func send(_ m: AlertMessage) {
        guard let center else { return }
        center.delegate = self
        let c = UNMutableNotificationContent()
        c.title = m.title; c.body = m.body; c.userInfo = ["search": m.search]
        center.add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
    }

    nonisolated func userNotificationCenter(_ c: UNUserNotificationCenter, willPresent n: UNNotification) async -> UNNotificationPresentationOptions { [.banner, .list] }
    nonisolated func userNotificationCenter(_ c: UNUserNotificationCenter, didReceive r: UNNotificationResponse) async {
        let q = r.notification.request.content.userInfo["search"] as? String ?? ""
        await MainActor.run { NSApp.activate(); onOpen?(q) }
    }
}

struct HistoryTabs: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        HStack {
            Picker("History", selection: $model.historyTab) { ForEach(HistoryTab.allCases) { Text($0.rawValue).tag($0) } }.pickerStyle(.segmented).labelsHidden().fixedSize()
            Spacer()
        }.padding(.horizontal, 14).padding(.vertical, 8)
    }
}

/// Totals per program and destination, read from the file on this Mac.
struct SavedHistory: View {
    private struct Query: Equatable { var days: Double; var new: Bool; var text: String; var on: Bool }
    @EnvironmentObject var model: AppModel
    @State private var days = 7.0
    @State private var new = false

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 16) {
                Picker("Period", selection: $days) { Text("24 hours").tag(1.0); Text("7 days").tag(7.0); Text("30 days").tag(30.0); Text("Everything").tag(36_500.0) }.fixedSize()
                Toggle("Only new destinations", isOn: $new).help("Places a program first contacted in this period")
                Spacer()
                Text("\(model.visits.count) shown").foregroundStyle(.secondary)
            }.padding(.horizontal, 14).padding(.vertical, 8)
            Divider()
            if !model.historyOn { Notice(icon: "pause.circle", tint: .orange, text: "History is off, so nothing new is saved. Turn it on in Settings.") }
            if model.visits.isEmpty {
                ContentUnavailableView(model.search.isEmpty ? "Nothing saved for this period" : "No matches", systemImage: "clock", description: Text("Saved totals appear within about a minute. Commands, folders and contents are never saved.")).frame(maxHeight: .infinity)
            } else {
                Table(model.visits) {
                    TableColumn("App") { v in Text(v.who).lineLimit(1).help(v.who) }.width(min: 120, ideal: 170)
                    TableColumn("Destination") { v in
                        VStack(alignment: .leading, spacing: 1) {
                            HStack(spacing: 4) {
                                if v.look { Image(systemName: "eye").foregroundStyle(.orange).help("Was worth a look").accessibilityLabel("Was worth a look") }
                                Text(v.destination).lineLimit(1).truncationMode(.middle)
                            }
                            Text("\(v.owner.isEmpty ? "" : v.owner + " · ")\(v.proto) \(String(v.port))").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }.help(v.destination).textSelection(.enabled)
                    }.width(min: 200, ideal: 320)
                    TableColumn("Likely purpose") { v in Text(v.purpose == .unknown ? "Unknown" : v.purpose.title).foregroundStyle(v.purpose == .unknown ? .secondary : .primary) }.width(min: 110, ideal: 150)
                    TableColumn("Connections") { v in Text("\(v.connections)").monospacedDigit() }.width(80)
                    TableColumn("Received / sent") { v in Text("\(size(UInt64(max(0, v.received)))) / \(size(UInt64(max(0, v.sent))))").monospacedDigit() }.width(min: 130, ideal: 160)
                    TableColumn("Last contact") { v in Text(day(v.last)).monospacedDigit().help("First in this period: \(day(v.first))") }.width(min: 130, ideal: 150)
                }
            }
        }
        .task(id: Query(days: days, new: new, text: model.search, on: model.historyOn)) {
            // Wait for the typing to pause, then keep the page current while it is open.
            try? await Task.sleep(for: .milliseconds(250))
            while !Task.isCancelled { await model.loadVisits(days: days, onlyNew: new); try? await Task.sleep(for: .seconds(30)) }
        }
    }
    private func day(_ t: Double) -> String { Date(timeIntervalSince1970: t).formatted(.dateTime.month(.abbreviated).day().hour().minute()) }
}

struct LengthPicker: View {
    enum Kind: String, CaseIterable, Identifiable {
        case forever = "Until I unblock it", hour = "1 hour", tomorrow = "Until tomorrow", restart = "Until this Mac restarts", custom = "Until a set time"
        var id: String { rawValue }
        func length(_ end: Date) -> BlockLength {
            switch self {
            case .forever: .forever
            case .hour: .hours(1)
            case .tomorrow: .tomorrow()
            case .restart: .untilRestart()
            case .custom: .until(end)
            }
        }
    }
    @Binding var kind: Kind
    @Binding var end: Date
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Picker("Block for", selection: $kind) { ForEach(Kind.allCases) { Text($0.rawValue).tag($0) } }.fixedSize()
                if kind == .custom { DatePicker("End", selection: $end, in: Date()...).labelsHidden() }
            }
            if kind != .forever { Text("Wherebound has to be open to end the block. If it is closed then, the block ends the next time you open Wherebound.").font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
        }
    }
}

struct HistorySettings: View {
    @EnvironmentObject var model: AppModel
    @State private var confirm = false
    var body: some View {
        Section("Saved history") {
            Toggle("Save which app contacted what", isOn: $model.historyOn)
            Picker("Keep for", selection: $model.historyDays) { ForEach([7, 30, 90, 365], id: \.self) { Text("\($0) days").tag($0) } }.disabled(!model.historyOn)
            Button("Clear history…") { confirm = true }
                .confirmationDialog("Clear all saved history?", isPresented: $confirm) { Button("Clear history", role: .destructive) { model.clearHistory() } } message: { Text("This can't be undone. Alerts then learn again for a day.") }
            Text("Stays on this Mac in a file only you can read, left out of Time Machine. Saved: app, script file name, destination, owner, port, amounts, purpose and times. Never saved: commands, folders, open files, web addresses or contents.").font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct AlertSettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var learn = 1.0
    @State private var atLogin = SMAppService.mainApp.status == .enabled
    private func binding<T>(_ k: WritableKeyPath<AlertSettings, T>) -> Binding<T> { Binding(get: { model.alerts[keyPath: k] }, set: { v in model.change { $0[keyPath: k] = v } }) }

    var body: some View {
        Section("Alerts") {
            Toggle("Tell me when an app contacts a new place", isOn: Binding(get: { model.alerts.on }, set: { $0 ? model.turnOnAlerts(learnDays: learn) : model.change { $0.on = false } }))
            if model.alerts.on {
                if model.alerts.learnUntil > Date() { LabeledContent("Learning quietly until", value: model.alerts.learnUntil.formatted(date: .abbreviated, time: .shortened)); Button("Stop learning and start alerts") { model.change { $0.learnUntil = Date() } } }
                if model.profiles.count > 1 { LabeledContent("In the profile “\(model.profile.name)”", value: model.profile.alerts.title) }
                Toggle("Leave out web browsers", isOn: binding(\.muteBrowsers))
                Stepper("At most \(model.alerts.dailyCap) a day", value: binding(\.dailyCap), in: 1...100)
                ForEach(model.alerts.muted.sorted(), id: \.self) { a in LabeledContent("Muted: \(a)") { Button("Unmute") { model.change { $0.muted.remove(a) } } } }
            } else {
                Picker("Learn quietly first", selection: $learn) { Text("Not at all").tag(0.0); Text("1 day").tag(1.0); Text("3 days").tag(3.0); Text("1 week").tag(7.0) }
            }
            Text("An alert tells you about a connection. It never stops one. While alerts are on, closing the window leaves Wherebound running; quit it from its menu.").font(.caption).foregroundStyle(.secondary)
        }
        Section("Starting") {
            Toggle("Open at login", isOn: Binding(get: { atLogin }, set: { on in
                do { if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() } } catch { model.message = "macOS did not change this: \(error.localizedDescription)" }
                atLogin = SMAppService.mainApp.status == .enabled
            }))
            Text("Timed blocks and alerts work only while Wherebound is open.").font(.caption).foregroundStyle(.secondary)
        }
    }
}
