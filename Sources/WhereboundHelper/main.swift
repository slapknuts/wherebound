// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Privileged

// Started as root by the macOS administrator prompt, for one Wherebound session.
Helper.run(Array(CommandLine.arguments.dropFirst()))
