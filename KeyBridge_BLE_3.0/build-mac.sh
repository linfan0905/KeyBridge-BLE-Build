#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/KeyBridgeBLEMac.app/Contents/MacOS
xcrun --sdk macosx swiftc -swift-version 5 -O -target "$(uname -m)-apple-macos12.0" Sources/Common.swift Sources/main.swift -o build/KeyBridgeBLEMac.app/Contents/MacOS/KeyBridgeBLEMac
cat > build/KeyBridgeBLEMac.app/Contents/Info.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>local.keybridge.ble.mac</string><key>CFBundleExecutable</key><string>KeyBridgeBLEMac</string><key>CFBundleName</key><string>KeyBridge BLE Mac</string><key>CFBundlePackageType</key><string>APPL</string><key>NSBluetoothAlwaysUsageDescription</key><string>Connect to your paired iPad KeyBridge relay.</string></dict></plist>
PLIST
codesign --force --sign - build/KeyBridgeBLEMac.app
printf 'Built: %s\n' "$PWD/build/KeyBridgeBLEMac.app"
