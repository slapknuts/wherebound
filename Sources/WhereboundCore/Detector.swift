// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import SystemConfiguration

public enum BlockerChoice: String, Codable, CaseIterable, Identifiable, Sendable {
    case lulu, pihole, littlesnitch, viewOnly
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .lulu: "LuLu"
        case .pihole: "Pi-hole"
        case .littlesnitch: "Little Snitch (export only)"
        case .viewOnly: "View only"
        }
    }
    public var explanation: String {
        switch self {
        case .lulu: "Blocks names and addresses on this Mac, for every app. Free and open source. You turn it on once in LuLu's settings."
        case .pihole: "Blocks names for every device that uses the Pi-hole. It can't block addresses, or apps that use their own name lookup."
        case .littlesnitch: "Wherebound can't add rules to Little Snitch. It writes a rule file that you add there yourself."
        case .viewOnly: "Shows connections and blocks nothing."
        }
    }
}

/// What is on this Mac. Found by looking at installed apps and system extensions, nothing else.
public struct FoundBlocker: Identifiable, Equatable, Sendable {
    public let name: String
    public let appInstalled: Bool, extensionActive: Bool
    /// Nil when Wherebound knows no supported way to work with it.
    public let choice: BlockerChoice?
    public init(name: String, appInstalled: Bool, extensionActive: Bool, choice: BlockerChoice?) {
        self.name = name; self.appInstalled = appInstalled; self.extensionActive = extensionActive; self.choice = choice
    }
    public var id: String { name }
    public var state: String {
        switch (appInstalled, extensionActive) {
        case (true, true): "installed and running"
        case (true, false): "installed, filter not seen running"
        case (false, true): "only its network extension was found, not the app"
        default: "not found"
        }
    }
}

public enum Detector {
    private static let known: [(name: String, apps: [String], extensions: [String], choice: BlockerChoice?)] = [
        ("LuLu", ["LuLu.app"], ["com.objective-see.lulu."], .lulu),
        ("Little Snitch", ["Little Snitch.app"], ["at.obdev.littlesnitch."], .littlesnitch),
        ("AdGuard", ["AdGuard.app", "AdGuard for Mac.app"], ["com.adguard."], nil),
        ("Trend Micro", ["TrendMicro.localized", "Trend Micro Antivirus.app"], ["com.trendmicro."], nil),
        ("Malwarebytes", ["Malwarebytes.app"], ["com.malwarebytes."], nil),
        ("Radio Silence", ["Radio Silence.app"], ["com.radiosilenceapp."], nil),
        ("Vallum", ["Vallum.app"], ["com.vallumfirewall."], nil),
        ("Murus", ["Murus.app"], [], nil),
        ("NextDNS", ["NextDNS.app"], ["io.nextdns."], nil),
    ]

    public static func find() -> [FoundBlocker] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return find(extensions: activeExtensions(runList())) { a in ["/Applications/", home + "/Applications/"].contains { FileManager.default.fileExists(atPath: $0 + a) } }
    }

    static func find(extensions: Set<String>, exists: (String) -> Bool) -> [FoundBlocker] {
        known.compactMap { k in
            let app = k.apps.contains(where: exists), ext = extensions.contains { e in k.extensions.contains(where: e.hasPrefix) }
            return app || ext ? FoundBlocker(name: k.name, appInstalled: app, extensionActive: ext, choice: k.choice) : nil
        }
    }

    /// Bundle IDs from `systemextensionsctl list` that are activated and enabled.
    static func activeExtensions(_ text: String) -> Set<String> {
        Set(text.split(separator: "\n").compactMap { line in
            guard line.contains("[activated enabled]") else { return nil }
            return line.split(whereSeparator: { $0 == "\t" || $0 == " " }).first { $0.filter { $0 == "." }.count >= 2 && !$0.hasPrefix("(") }.map(String.init)
        })
    }

    private static func runList() -> String {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/systemextensionsctl"); p.arguments = ["list"]
        p.standardOutput = pipe; p.standardError = FileHandle.nullDevice; p.standardInput = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return "" }
        DispatchQueue.global().asyncAfter(deadline: .now() + 8) { if p.isRunning { p.terminate() } }
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(decoding: d, as: UTF8.self)
    }

    /// Places a Pi-hole would be: this Mac's current DNS servers, if they are in a private network, and pi.hole.
    public static func piHoleCandidates() -> [String] {
        let dns = SCDynamicStoreCopyValue(nil, "State:/Network/Global/DNS" as CFString) as? [String: Any]
        return candidates(dns?["ServerAddresses"] as? [String] ?? [])
    }
    static func candidates(_ servers: [String]) -> [String] {
        let near = servers.compactMap { IPAddress($0) }.filter { !$0.isPublic && $0.description != "127.0.0.1" && $0.description != "100.100.100.100" }
        return ["pi.hole"] + near.map { $0.isV6 ? "[\($0)]" : $0.description }
    }

    /// Asks each candidate whether it is a Pi-hole. Runs only after a click and sends no password.
    public static func findPiHole() async -> String? {
        for host in piHoleCandidates().prefix(5) {
            for s in [PiHoleClient.Settings(address: "https://" + host), .init(address: "http://" + host, allowHTTP: true)] {
                guard let c = try? PiHoleClient(s) else { continue }
                defer { c.close() }
                do { if try await c.looksLikePiHole() { return s.address } } catch PiHoleClient.Failure.certificate { return s.address } catch {}
            }
        }
        return nil
    }
}
