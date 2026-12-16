#!/usr/bin/env bash
# Builds dist/Gatehouse-x86_64.AppImage, or the file given as the first
# argument. Needs `appimagetool` in PATH.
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

OUT="${1:-dist/Gatehouse-x86_64.AppImage}"
mkdir -p "$(dirname "$OUT")"
ARCH=x86_64 appimagetool "$APPDIR" "$OUT"
echo "Built $OUT"
