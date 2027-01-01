#!/bin/sh
# SPDX-FileCopyrightText: 2026 slapknuts
# SPDX-License-Identifier: GPL-3.0-only
# Draws Resources/Wherebound.icns and the picture for the README.
set -e
cd "$(dirname "$0")/.."
t=$(mktemp -d)/Wherebound.iconset; mkdir "$t"
swift scripts/icon.swift "$t"
mkdir -p Resources
iconutil -c icns "$t" -o Resources/Wherebound.icns
cp "$t/icon_128x128@2x.png" Resources/icon.png
rm -rf "$(dirname "$t")"
