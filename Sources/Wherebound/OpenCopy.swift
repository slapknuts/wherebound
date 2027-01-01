// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import AppKit
import WhereboundCore

/// Held until Wherebound quits.
@MainActor private var held: OneCopy?

/// Shows a copy that is already open and quits this one, before anything is read or written.
@MainActor func stopIfAlreadyOpen() {
    let lock = OneCopy(folder: Paths.support)
    // A test run with its own folder can't clash with the real one.
    let ids = [Bundle.main.bundleIdentifier ?? "local.wherebound.app", Earlier.bundleID]
    let other = args.contains("--support") ? nil : ids.flatMap { NSRunningApplication.runningApplications(withBundleIdentifier: $0) }
        .filter { $0.processIdentifier != getpid() && !$0.isTerminated }.min { ($0.launchDate ?? .distantPast) < ($1.launchDate ?? .distantPast) }
    guard OneCopy.shouldYield(hasLock: lock != nil, otherStarted: other.map { $0.launchDate ?? .distantPast }, mine: Date()) else { held = lock; return }
    guard let other else { exit(0) }
    if let there = other.bundleURL, there.standardizedFileURL != Bundle.main.bundleURL.standardizedFileURL {
        NSApplication.shared.setActivationPolicy(.regular)
        NSApp.activate()
        let a = NSAlert()
        let earlier = other.bundleIdentifier == Earlier.bundleID
        a.messageText = earlier ? "\(Earlier.name), the earlier version of Wherebound, is open" : "Another copy of Wherebound is already open"
        a.informativeText = "It is at \(there.path). Two copies at once could overwrite each other's blocks. To use this copy, quit the other one first."
        a.addButton(withTitle: "Show the open copy")
        a.addButton(withTitle: "Cancel")
        if a.runModal() != .alertFirstButtonReturn { exit(0) }
    }
    // Opening it again also brings back a closed window.
    let c = NSWorkspace.OpenConfiguration()
    if let url = other.bundleURL { NSWorkspace.shared.openApplication(at: url, configuration: c) { _, _ in exit(0) } } else { other.activate(); exit(0) }
    RunLoop.main.run(until: Date().addingTimeInterval(5))
    exit(0)
}
