#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Safe production installer & rollback script for the patched virtax-worker binary.
# Usage:
#   sudo bash scripts/install-worker-ipv6.sh /path/to/patched/virtax-worker
#   sudo bash scripts/install-worker-ipv6.sh --rollback
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root (sudo bash $0 ...)" >&2
  exit 1
fi

BIN="/usr/local/bin/virtax-worker"
BACKUP="/usr/local/bin/virtax-worker.stock"
PIN_DIR="${VIRTAX_PIN_DIR:-/sys/fs/bpf/virtax-net}"

wait_healthy() {
  for _ in $(seq 1 40); do
    if systemctl is-active --quiet virtax-worker.service \
      && [ -e "$PIN_DIR/VIRTAX_CONFIG" ] \
      && [ -e "$PIN_DIR/VX_REASONS" ] \
      && [ -e "$PIN_DIR/VX_EGRESS_CFG" ] \
      && [ -e "$PIN_DIR/VX_EGRESS6" ] \
      && [ -e "$PIN_DIR/VX_NODES6" ] \
      && [ -e "$PIN_DIR/VX_SRV6_WAYS" ] \
      && [ -e "$PIN_DIR/VX_SRV6_STATS" ] \
      && [ -d "$PIN_DIR/taps-v6" ]; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

wait_stock_healthy() {
  for _ in $(seq 1 30); do
    if systemctl is-active --quiet virtax-worker.service && [ -e "$PIN_DIR/VIRTAX_CONFIG" ]; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

rollback_now() {
  if [ ! -f "$BACKUP" ]; then
    echo "ERROR: backup $BACKUP not found" >&2
    exit 1
  fi
  echo "Rolling back $BIN from $BACKUP..."
  systemctl stop virtax-worker.service || true
  cp -a "$BACKUP" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
  systemctl start virtax-worker.service
  wait_stock_healthy
  echo "OK: rolled back to stock virtax-worker (active)"
}

if [ "${1:-}" = "--rollback" ]; then
  rollback_now
  exit 0
fi

NEW_BIN="${1:-}"
if [ -z "$NEW_BIN" ] || [ ! -x "$NEW_BIN" ]; then
  echo "Usage: sudo bash $0 /path/to/virtax-worker | --rollback" >&2
  exit 1
fi

if [ ! -f "$BACKUP" ]; then
  cp -a "$BIN" "$BACKUP"
  echo "Backed up stock binary -> $BACKUP"
fi

echo "Installing $NEW_BIN -> $BIN..."
install -m 0755 "$NEW_BIN" "$BIN.new"
systemctl stop virtax-worker.service
mv -f "$BIN.new" "$BIN"
systemctl start virtax-worker.service

if ! wait_healthy; then
  echo "ERROR: patched virtax-worker failed healthcheck (service/maps/taps-v6) — auto-rolling back!" >&2
  journalctl -u virtax-worker.service -n 40 --no-pager >&2 || true
  rollback_now
  exit 1
fi

echo "OK: patched virtax-worker active; all 6 vx-ipv6/SRv6 maps pinned in $PIN_DIR and taps-v6 ready"
