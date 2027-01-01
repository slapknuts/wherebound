// swift-tools-version:5.9
// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only
import PackageDescription

let package = Package(
    name: "Wherebound",
    platforms: [.macOS(.v14)],
    targets: [
        // Thin C shim: libpcap, libproc, zlib and openpty, all part of macOS.
        .target(name: "CSystem", linkerSettings: [.linkedLibrary("pcap"), .linkedLibrary("z")]),
        // Everything that may run as root. Kept small and free of other parts of the app.
        .target(name: "CHelper", linkerSettings: [.linkedLibrary("bsm"), .linkedLibrary("sandbox")]),
        .target(name: "Privileged", dependencies: ["CHelper"]),
        .executableTarget(name: "WhereboundHelper", dependencies: ["Privileged"]),
        .target(name: "WhereboundCore", dependencies: ["CSystem", "Privileged"], resources: [.embedInCode("purpose-rules.json"), .embedInCode("sharing-companies.json"), .embedInCode("sharing_filter.py")]),
        .executableTarget(name: "Wherebound", dependencies: ["WhereboundCore"]),
        .testTarget(name: "WhereboundCoreTests", dependencies: ["WhereboundCore", "Privileged", "WhereboundHelper"]),
    ]
)
