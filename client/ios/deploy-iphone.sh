#!/bin/sh
# Деплой ObfVpn на физический iPhone: сначала снимаем старую сборку с устройства и локальный DerivedData,
# затем чистая сборка Release и установка.
set -euo pipefail

IOS_DIR="$(cd "$(dirname "$0")" && pwd)"
VPN_DIR="$IOS_DIR/ObfVpn"
DERIVED="$VPN_DIR/build-iphone"
SCHEME="ObfVpn"
CONFIG="Release"
BUNDLE="myvpn.app.ObfVpn"

# UDID: первый аргумент, или переменная DEVICE_UDID, или значение по умолчанию (замени под свой телефон).
DEVICE="${1:-${DEVICE_UDID:-00008101-0010758114C3003A}}"

echo "==> uninstall $BUNDLE from device $DEVICE (ok if not installed)"
xcrun devicectl device uninstall app --device "$DEVICE" "$BUNDLE" 2>/dev/null || true

echo "==> rm -rf $DERIVED"
rm -rf "$DERIVED"

echo "==> xcodebuild $CONFIG"
cd "$VPN_DIR"
xcodebuild -project ObfVpn.xcodeproj -scheme "$SCHEME" -configuration "$CONFIG" \
  -destination 'generic/platform=iOS' -derivedDataPath ./build-iphone build

APP="$DERIVED/Build/Products/${CONFIG}-iphoneos/ObfVpn.app"
echo "==> install $APP"
xcrun devicectl device install app --device "$DEVICE" "$APP"
echo "==> done"
