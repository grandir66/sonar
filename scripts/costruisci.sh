#!/usr/bin/env bash
# Prepara i file da distribuire: l'app per Mac in uno zip e un file solo per Linux.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p dist
rm -rf dist/ascolto-linux-* dist/Ascolto*
for a in amd64 arm64; do
  GOOS=linux GOARCH=$a CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "dist/sonar-linux-$a" ./ascolto
done
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o dist/sonar-windows-amd64.exe ./ascolto
if [ "$(uname)" = Darwin ]; then
  bash mac/costruisci.sh
  rm -f dist/Sonar-mac.zip
  ditto -c -k --keepParent "dist/Sonar.app" dist/Sonar-mac.zip
fi
ls -lh dist
