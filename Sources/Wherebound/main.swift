// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import AppKit
import SwiftUI

let args = CommandLine.arguments
if let i = args.firstIndex(of: "--cli") {
    runCLI(seconds: args.dropFirst(i + 1).first.flatMap(Double.init) ?? 15,
           match: args.firstIndex(of: "--match").flatMap { args.dropFirst($0 + 1).first }, details: args.contains("--details"))
} else if let i = args.firstIndex(of: "--counts") {
    runCounts(seconds: args.dropFirst(i + 1).first.flatMap(Double.init) ?? 60)
} else if args.contains("--explain-sample") {
    runExplainSample()
} else {
    if !args.contains("--sample") { MainActor.assumeIsolated { stopIfAlreadyOpen() } }
    WhereboundApp.main()
}
