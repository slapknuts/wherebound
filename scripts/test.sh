#!/bin/sh
# SPDX-FileCopyrightText: 2026 slapknuts
# SPDX-License-Identifier: GPL-3.0-only
# Runs the unit tests in parallel and prints only what matters.
cd "$(dirname "$0")/.." || exit 1
log=$(mktemp); swift test --parallel >"$log" 2>&1; code=$?
sed 's/\x1b\[[0-9;]*m//g' "$log" | grep -E 'error:|✘|XCTAssert|failed|tests? passed|Executed|^\[[0-9]+/[0-9]+\] Testing' | sort -u | cut -c1-260 | tail -40
rm -f "$log"; echo "exit $code"; exit $code
