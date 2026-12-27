# Test Suite Guide (For Judges & Builders)

Every claim in `vx-ipv6` maps to a real, runnable check — zero mocked screenshots or invented numbers.

## 1. Offline Verification (No Linux Server Needed — ~60 seconds)

Run everything in one command:

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1
```

Or step-by-step on Linux / macOS / Windows:

```bash
# Rust core + tap engine (14 unit tests)
cargo test --workspace

# CLI planner, NA/RA frame builder, packet tracer & selftest
cargo run --quiet --bin vx-ipv6 -- plan virtax-prod-eu 1 3
cargo run --quiet --bin vx-ipv6 -- ndp virtax-prod-eu 1 1
cargo run --quiet --bin vx-ipv6 -- trace deny 2606:4700:4700::1111 443
cargo run --quiet --bin vx-ipv6 -- selftest

# Standalone compile check on all 3 Virtax drop-in patch modules
rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/ndp.rs -o /tmp/ndp.rlib
rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/ipv6_egress.rs -o /tmp/ipv6_egress.rlib
rustc --crate-type lib --edition 2021 patches/control/network_v6.rs -o /tmp/network_v6.rlib

# TypeScript parity tests (7 tests — directly loads tests/vectors/rfc_vectors.json), strict typecheck & Next.js build
cd web && npm test && npm run typecheck && npm run build

# Independent Python RFC 4861 / 4862 / 4443 / 8106 wire-format verifier
python tests/interop/verify_ndp_frames.py virtax-prod-eu
```

Shared cross-language RFC vectors live in [`vectors/rfc_vectors.json`](vectors/rfc_vectors.json) (verifying byte-for-byte parity between Rust and TypeScript for `virtax-prod-eu`: `fd1f:b15d:3ec4::/48`, 32-byte NA hex, and 88-byte RA hex).

## 2. Live Virtax Cluster Proof (Linux KVM, kernel ≥ 6.17)

On any running Virtax cluster (see our recorded output in [`../docs/LIVE_PROOF.md`](../docs/LIVE_PROOF.md)):

```bash
export VIRTAX_API="<your-control-ip-or-https-hostname>"
export VIRTAX_API_KEY="<key-from-vx-key-create>"
bash tests/live/verify_live_virtax.sh
```

It creates a temporary network + busybox microVM, prints `ip addr show dev eth0`, asserts `mtu 1450`, checks whether link-local `fe80::` is stuck in `tentative`, and cleans up automatically on exit.

## 3. UI Routes to Check Locally

Start with `cd web && npm run start`:
- `http://localhost:3000/` — Editorial landing page
- `http://localhost:3000/pitch` — 8-slide BlockFrame pitch deck (`←` / `→` / `Space`)
- `http://localhost:3000/workspace` — Interactive planner, packet tracer (including `PMTUD (Type 2)`), 128-bit firewall auditor, NDP/RA hex builder, and patch map
- `http://localhost:3000/api/health` — Reports `"mode": "live-configured"` when `VIRTAX_API` + `VIRTAX_API_KEY` are set, else `"local-engine"`
