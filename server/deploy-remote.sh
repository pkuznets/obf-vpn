#!/bin/sh
# Сборка native на удалённом Linux-хосте и перезапуск obfvpn (CLI --server --subnet).
# Использование из корня репозитория:
#   sh server/deploy-remote.sh
#   SSH_HOST=user@host sh server/deploy-remote.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SSH_HOST="${SSH_HOST:-root@5.188.27.122}"
REMOTE_DIR="${REMOTE_DIR:-/root/obfvpn}"
REMOTE_TMP="${REMOTE_TMP:-/tmp/obfvpn-build}"

echo "==> rsync native -> $SSH_HOST:$REMOTE_TMP"
ssh -o BatchMode=yes "$SSH_HOST" "rm -rf '$REMOTE_TMP' && mkdir -p '$REMOTE_TMP/src'"
rsync -az "$ROOT/native/Makefile" "$SSH_HOST:$REMOTE_TMP/"
rsync -az "$ROOT/native/src/"*.c "$ROOT/native/src/"*.h "$SSH_HOST:$REMOTE_TMP/src/"

echo "==> remote make"
ssh -o BatchMode=yes "$SSH_HOST" "cd '$REMOTE_TMP' && make clean && make"

echo "==> install + restart (kill obfvpn, copy binary, nohup)"
ssh -o BatchMode=yes "$SSH_HOST" sh <<EOF
set -e
mkdir -p "$REMOTE_DIR"
if pgrep -x obfvpn >/dev/null; then
  kill "\$(pgrep -x obfvpn)" || true
  sleep 1
fi
cp -a "$REMOTE_DIR/obfvpn" "$REMOTE_DIR/obfvpn.bak.\$(date +%Y%m%d%H%M%S)" 2>/dev/null || true
cp "$REMOTE_TMP/obfvpn" "$REMOTE_DIR/obfvpn"
chmod +x "$REMOTE_DIR/obfvpn"
cd "$REMOTE_DIR"
nohup ./obfvpn --server --subnet 10.8.0.0/24 --listen 5555 >>server.log 2>&1 &
sleep 1
pgrep -a obfvpn || true
EOF

echo "==> done ($SSH_HOST)"
