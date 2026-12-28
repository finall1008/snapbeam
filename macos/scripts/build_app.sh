#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SNAPBEAM_VERSION="${SNAPBEAM_VERSION:-0.1.6}"
SNAPBEAM_BUILD="${SNAPBEAM_BUILD:-1}"
SNAPBEAM_SKIP_CODESIGN="${SNAPBEAM_SKIP_CODESIGN:-0}"

cd "${MACOS_DIR}"

echo "[SnapBeam] Building release binary (${SNAPBEAM_VERSION})..."
swift build -c release

BIN_DIR="$(swift build -c release --show-bin-path)"
BIN_PATH="${BIN_DIR}/SnapBeamApp"

if [[ ! -x "${BIN_PATH}" ]]; then
    echo "Error: release binary not found at ${BIN_PATH}" >&2
    exit 1
fi

APP_DIR="${MACOS_DIR}/build/SnapBeam.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_BUNDLE_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

rm -rf "${APP_DIR}"
mkdir -p "${MACOS_BUNDLE_DIR}" "${RESOURCES_DIR}"

cp "${BIN_PATH}" "${MACOS_BUNDLE_DIR}/SnapBeamApp"
chmod +x "${MACOS_BUNDLE_DIR}/SnapBeamApp"

cat > "${CONTENTS_DIR}/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>SnapBeam</string>
    <key>CFBundleExecutable</key>
    <string>SnapBeamApp</string>
    <key>CFBundleIdentifier</key>
    <string>dev.finall.snapbeam</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>SnapBeam</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${SNAPBEAM_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${SNAPBEAM_BUILD}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
    </dict>
</dict>
</plist>
PLIST

if [[ "${SNAPBEAM_SKIP_CODESIGN}" != "1" ]] && command -v codesign >/dev/null 2>&1; then
    codesign --force --deep --sign - "${APP_DIR}"
fi

echo "[SnapBeam] Built app bundle at: ${APP_DIR}"
