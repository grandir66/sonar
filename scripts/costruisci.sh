#!/usr/bin/env bash
# Prepara i file da distribuire: l'app per Mac in uno zip e un file solo per Linux.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# TAGS=marchio DEST=dist/nostra: la copia col nostro logo, che non si pubblica.
D=${DEST:-dist}; export DEST="$D" TAGS="${TAGS:-}"
mkdir -p "$D"
VER=$(sed -n 's/.*CFBundleShortVersionString<\/key><string>\([0-9.]*\).*/\1/p' mac/costruisci.sh)
rm -rf dist/ascolto-linux-* dist/Ascolto*
for a in amd64 arm64; do
  GOOS=linux GOARCH=$a CGO_ENABLED=0 go build -tags "$TAGS" -trimpath -buildvcs=false -ldflags="-s -w -X main.versioneSonar=$VER" -o "$D/sonar-linux-$a" ./ascolto
done
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags "$TAGS" -trimpath -buildvcs=false -ldflags="-s -w -X main.versioneSonar=$VER" -o "$D/sonar-windows-amd64.exe" ./ascolto
if [ "$(uname)" = Darwin ]; then
  bash mac/costruisci.sh
  rm -f "$D/Sonar-mac.zip"
  ditto -c -k --keepParent "$D/Sonar.app" "$D/Sonar-mac.zip"
fi
ls -lh "$D"
