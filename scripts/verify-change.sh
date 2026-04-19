#!/bin/sh
# Сборка ядра + ObfVpnCore и проверка HELLO к профилю (как вручную: swift build … && obfvpn-cli hello).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> make -C native"
make -C native

echo "==> swift build -c release (ObfVpnCore)"
cd client/swift/ObfVpnCore
swift build -c release

if [ "${VERIFY_SKIP_HELLO:-0}" = 1 ]; then
    echo "==> VERIFY_SKIP_HELLO=1 — пропуск obfvpn-cli hello"
    exit 0
fi

PROFILE="${VERIFY_PROFILE:-$ROOT/profile.json}"
if [ ! -f "$PROFILE" ]; then
    echo "error: profile not found: $PROFILE (set VERIFY_PROFILE)" >&2
    exit 1
fi

echo "==> obfvpn-cli hello $PROFILE"
.build/release/obfvpn-cli hello "$PROFILE"
echo "==> verify OK"
