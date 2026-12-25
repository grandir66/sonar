#!/bin/bash
# Crea «dist/Sonar.app». Per costruirla servono gli strumenti di Apple e Go; per usarla, niente.
set -euo pipefail
cd "$(dirname "$0")/.."
D=${DEST:-dist}; APP="$D/Sonar.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
T=$(mktemp -d "${TMPDIR:-/tmp}/icona.XXXXXX"); mkdir "$T/i.iconset"
swift mac/icona.swift "$T/i.iconset"
iconutil -c icns "$T/i.iconset" -o "$APP/Contents/Resources/icona.icns"
rm -rf "$T"
# Un'app sola per i Mac Apple e per quelli Intel.
B=$(mktemp -d "${TMPDIR:-/tmp}/ascolto.XXXXXX")
VER=$(sed -n 's/.*CFBundleShortVersionString<\/key><string>\([0-9.]*\).*/\1/p' "$0")
for a in arm64 x86_64; do
  swiftc -O -target "$a-apple-macos13.0" -o "$B/finestra-$a" mac/App.swift
  GOOS=darwin GOARCH=${a/x86_64/amd64} CGO_ENABLED=0 go build -tags "${TAGS:-}" -trimpath -buildvcs=false -ldflags="-s -w -X main.versioneSonar=$VER" -o "$B/motore-$a" ./ascolto
done
lipo -create -output "$APP/Contents/MacOS/sonar" "$B"/finestra-*
lipo -create -output "$APP/Contents/MacOS/engine" "$B"/motore-*
rm -rf "$B"
cat > "$APP/Contents/Info.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Sonar</string><key>CFBundleIdentifier</key><string>io.github.grandir66.sonar</string>
<key>CFBundleExecutable</key><string>sonar</string><key>CFBundleIconFile</key><string>icona</string>
<key>CFBundlePackageType</key><string>APPL</string><key>CFBundleShortVersionString</key><string>0.51.2</string>
<key>NSLocalNetworkUsageDescription</key><string>Used by the scans, only when you start them.</string>
<key>LSMinimumSystemVersion</key><string>13.0</string><key>NSHighResolutionCapable</key><true/>
<key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>
</dict></plist>
P
codesign --force --sign - "$APP/Contents/MacOS/engine"
codesign --force --sign - "$APP"
codesign --verify --deep --strict "$APP"
echo "Pronta: $PWD/$APP"
