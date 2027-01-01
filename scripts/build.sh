#!/bin/sh
# SPDX-FileCopyrightText: 2026 slapknuts
# SPDX-License-Identifier: GPL-3.0-only
# Builds Wherebound.app, or the .app given as an argument. Ad hoc signed: runs on this Mac only.
set -e
cd "$(dirname "$0")/.."
out=${1:-Wherebound.app}
case "$out" in *.app) ;; *) echo "The name must end in .app"; exit 1;; esac
swift build -c release --product Wherebound
swift build -c release --product WhereboundHelper
bin=$(swift build -c release --show-bin-path)/Wherebound
new=.build/Wherebound.app
rm -rf "$new"
mkdir -p "$new/Contents/MacOS"
cp "$bin" "$new/Contents/MacOS/Wherebound"
mkdir -p "$new/Contents/Helpers"
cp "$(dirname "$bin")/WhereboundHelper" "$new/Contents/Helpers/WhereboundHelper"
mkdir -p "$new/Contents/Resources"
cp Resources/Wherebound.icns "$new/Contents/Resources/Wherebound.icns"
cat > "$new/Contents/Info.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.wherebound.app</string>
<key>CFBundleName</key><string>Wherebound</string>
<key>CFBundleExecutable</key><string>Wherebound</string>
<key>CFBundleIconFile</key><string>Wherebound</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.2</string>
<key>CFBundleVersion</key><string>3</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
P
codesign --force --sign - --identifier local.wherebound.helper "$new/Contents/Helpers/WhereboundHelper"
codesign --force --sign - "$new"
rm -rf "$out"
mv "$new" "$out"
echo "Built $out"
