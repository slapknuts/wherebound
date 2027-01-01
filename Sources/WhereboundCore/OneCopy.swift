// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// Lets one Wherebound at a time use a data folder. Each copy keeps the blocks in memory,
/// so two at once would overwrite each other's. macOS drops the lock when the holder ends, even in a crash.
public final class OneCopy {
    private let fd: Int32

    /// Nil when another copy has the folder.
    public init?(folder: URL) {
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        fd = open(folder.appendingPathComponent("open.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        // A folder that can't be written can't be damaged either.
        guard fd >= 0 else { return }
        if flock(fd, LOCK_EX | LOCK_NB) != 0, errno == EWOULDBLOCK { close(fd); return nil }
    }
    deinit { if fd >= 0 { close(fd) } }

    /// Whether to step back for a running copy. Versions before the lock can only be recognised by running already.
    public static func shouldYield(hasLock: Bool, otherStarted: Date?, mine: Date) -> Bool {
        guard hasLock else { return true }
        return otherStarted.map { mine.timeIntervalSince($0) > 3 } ?? false
    }
}
