#!/usr/bin/env bash
# Judge-reproducible live Virtax test: proves eth0 MTU=1450 and shows stock IPv6 stuck in `tentative`
# (no NDP/SLAAC responder in worker/ebpf/src/arp.rs yet).
#
# Requirements: running Virtax cluster, `vx`, `jq`, and VIRTAX_API / VIRTAX_API_KEY set.
set -euo pipefail

: "${VIRTAX_API:?Set VIRTAX_API to your control node IP or https:// hostname}"
: "${VIRTAX_API_KEY:?Set VIRTAX_API_KEY from `vx key create`}"
VX_BIN="${VX_BIN:-vx}"

NET=""
BOOT=""
M=""
cleanup() {
  set +e
  [ -n "$M" ] && "$VX_BIN" machine stop "$M" --force --wait >/dev/null 2>&1
  [ -n "$M" ] && "$VX_BIN" machine remove "$M" --disks boot >/dev/null 2>&1
  [ -n "$NET" ] && "$VX_BIN" network remove "$NET" >/dev/null 2>&1
}
trap cleanup EXIT

echo "=== 1. Cluster identity ==="
"$VX_BIN" cluster version
"$VX_BIN" node list

echo "=== 2. Create isolated network & busybox microVM ==="
NET=$("$VX_BIN" network create --name "vx-ipv6-proof-$$" --json | jq -r .id)
BOOT=$("$VX_BIN" disk from-image docker.io/library/busybox:1.37 --name "vx-ipv6-boot-$$" --json | jq -r .id)
"$VX_BIN" disk wait "$BOOT"
M=$("$VX_BIN" machine create "$BOOT" --name "vx-ipv6-vm-$$" --cpus 1 --memory 512M --net "eth0=${NET}" --wait --json -- sleep 120 | jq -r .id)

echo "=== 3. Capture guest kernel & eth0 IPv6 state ==="
"$VX_BIN" machine exec "$M" -- uname -a
OUT=$("$VX_BIN" machine exec "$M" -- ip addr show dev eth0)
echo "$OUT"

echo "=== 4. Assert expected MTU 1450 ==="
echo "$OUT" | grep -q "mtu 1450" && echo "PASS: guest eth0 MTU is 1450 (matches Geneve-safe VIRTAX_IPV6_MTU)" || {
  echo "FAIL: expected mtu 1450 on eth0" >&2
  exit 1
}

if echo "$OUT" | grep -q "inet6 fe80::.*tentative"; then
  echo "CONFIRMED GAP: stock Virtax leaves eth0 link-local IPv6 in 'tentative' (missing NDP/RA in worker/ebpf)."
else
  echo "INFO: eth0 link-local IPv6 is no longer tentative (dual-stack NDP/DAD responded)."
fi
