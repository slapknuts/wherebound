// SPDX-FileCopyrightText: 2026 slapknuts
// SPDX-License-Identifier: GPL-3.0-only

import XCTest
@testable import WhereboundCore

final class OneCopyTests: XCTestCase {
    func testSecondCopyIsRefusedUntilTheFirstEnds() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("wherebound-\(UUID())"), other = dir.appendingPathComponent("other")
        defer { try? FileManager.default.removeItem(at: dir) }
        var first = OneCopy(folder: dir); XCTAssertNotNil(first)
        XCTAssertNil(OneCopy(folder: dir)); XCTAssertNotNil(OneCopy(folder: other), "another folder is free")
        first = nil; XCTAssertNotNil(OneCopy(folder: dir))
    }
    func testYield() {
        let now = Date()
        func y(_ lock: Bool, _ ago: Double?) -> Bool { OneCopy.shouldYield(hasLock: lock, otherStarted: ago.map { now - $0 }, mine: now) }
        XCTAssertFalse(y(true, nil)); XCTAssertTrue(y(false, nil)); XCTAssertTrue(y(false, 1))
        XCTAssertTrue(y(true, 60), "an older version that has no lock"); XCTAssertFalse(y(true, 1), "started together: the lock decides, so one stays")
    }
}
