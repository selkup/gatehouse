#!/usr/bin/env bash
# Builds dist/Gatehouse-x86_64.AppImage. Needs `appimagetool` in PATH.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -p gatehouse-gui

APPDIR=target/AppDir
rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin"
cp target/release/gatehouse-gui "$APPDIR/usr/bin/gatehouse"
cp packaging/gatehouse.desktop "$APPDIR/gatehouse.desktop"
cp packaging/gatehouse.svg "$APPDIR/gatehouse.svg"
cat > "$APPDIR/AppRun" <<'RUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/gatehouse" "$@"
RUN
chmod +x "$APPDIR/AppRun"

mkdir -p dist
ARCH=x86_64 appimagetool "$APPDIR" dist/Gatehouse-x86_64.AppImage
echo "Built dist/Gatehouse-x86_64.AppImage"
