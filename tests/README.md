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
# Rust core, tap engine & SRv6 multi-path fabric (18 unit tests: 14 vx-ipv6-core + 4 vx-srv6-fabric)
cargo test --workspace

# CLI planner, NA/RA frame builder, packet tracer & selftest
cargo run --quiet --bin vx-ipv6 -- plan virtax-prod-eu 1 3
cargo run --quiet --bin vx-ipv6 -- ndp virtax-prod-eu 1 1
cargo run --quiet --bin vx-ipv6 -- trace deny 2606:4700:4700::1111 443
cargo run --quiet --bin vx-ipv6 -- selftest

# Standalone compile check on all 4 Virtax drop-in patch modules
rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/ndp.rs -o /tmp/ndp.rlib
rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/ipv6_egress.rs -o /tmp/ipv6_egress.rlib
rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/srv6_fabric.rs -o /tmp/srv6_fabric.rlib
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

## 3. Linux Kernel `BPF_PROG_TEST_RUN` Adversarial Suite (`tests/bpf_test_run/`)

Standalone Linux crate (intentionally outside root `Cargo.toml` because it depends on Linux-only `aya 0.16`). Runs **28 raw Ethernet assertions** straight inside the loaded `at_the_ipv6_machine` eBPF program using **isolated in-memory maps** on loopback (`ifindex = 1`):

```bash
cd tests/bpf_test_run
sudo cargo run --release -- /path/to/virtax-worker-ebpf
```

Covers IPv4/ARP pass-through (`72 ns/pkt` on `v0.1.26`; `78–79 ns/pkt` `v0.1.25` baseline), MAC & IPv6 anti-spoofing, rogue-RA/Redirect/`R=1` NA drops, fragment extension-header drop, RFC 3810 Hop-by-Hop Router Alert MLDv2 pass (`hop_limit = 1`), `::` DAD NS unicast-node drop, guest external NS egress drop, gateway `:53` pass / `:22` drop, `VX_NODES6` node-guard, `EGRESS_UNSET` / `EGRESS_NONE` / `Rules` deny `::/0`, bounded-TLV TCP SYN MSS `1440 → 1390` clamping (even, 2-`NOP`, and odd 1-`NOP` offsets), and exact NA/RA/TCP `0x0000` checksum checks. Verbatim output: [`../docs/BPF_TEST_RUN_PROOF.md`](../docs/BPF_TEST_RUN_PROOF.md) (`v0.1.25`) and [`../docs/PROD_WORKER_PROOF.md`](../docs/PROD_WORKER_PROOF.md) (`v0.1.26`).

## 4. Live Active-Active 2-Spine SRv6 ECMP & Dual-Stack Lab (`tests/live/verify_srv6_multipath.sh`)

On any Linux host with `iproute2`, `tcpdump`, and `python3` (kernel ≥ 6.17):

```bash
sudo bash tests/live/verify_srv6_multipath.sh
```

Builds 6 isolated netns (tenant MTU `1420`, IPv6-only underlay MTU `1500`, spine tag `0x01` matching `action End`, native equal-weight `nexthop encap seg6` multipath), asserts **40/40 IPv6 (`End.DT6`)** + **40/40 IPv4-in-SRv6 (`End.DX4`)** split across **both** spines simultaneously, verifies SRH Type 4 (`options [mss 1360]`), brings down `spine-a` mid-test to prove `0%` loss dual-stack failover to `spine-b`, and cleans up all 6 netns.

## 5. SRv6 `at_the_srv6_fabric` Kernel `BPF_PROG_TEST_RUN` Suite (`tests/bpf_srv6_test_run/`)

```bash
cd tests/bpf_srv6_test_run
sudo cargo run --release -- /path/to/virtax-worker-ebpf
```

Runs **13 raw Ethernet assertions** straight inside `at_the_srv6_fabric` (`PerCpuArray<u64>`, `49–104 ns/pkt` on `v0.1.26`, `way0=31 / way1=33` across 64 RFC 8200 flow labels, `last_entry=255` overflow guard, `way0_delta=0 way1_delta=20` in-kernel failover, fail-closed all-ways-inactive). Verbatim `v0.1.26` output: [`../docs/PROD_WORKER_PROOF.md`](../docs/PROD_WORKER_PROOF.md) (`v0.1.25` `Array` baseline `41–77 ns/pkt`: [`../docs/SRV6_FABRIC_PROOF.md`](../docs/SRV6_FABRIC_PROOF.md)).

## 6. Swapped `virtax-worker` (`v0.1.26`) Production E2E (`tests/live/verify_prod_worker_e2e.sh`)

```bash
# Install patched binary with .stock backup & auto-rollback
sudo bash scripts/install-worker-ipv6.sh /path/to/patched/virtax-worker

# Inspect / update pinned maps via direct Linux bpf(2) (no bpftool required)
sudo python3 scripts/vx-ipv6-ctl.py status

# Run full 7-step native vx CLI E2E (zero custom aya loader, zero arp on)
VIRTAX_API=... VIRTAX_API_KEY=... bash tests/live/verify_prod_worker_e2e.sh
```

Verbatim output (plus live 2-speaker TCP BGP FSM test and cross-VM Geneve proof): [`../docs/PROD_WORKER_PROOF.md`](../docs/PROD_WORKER_PROOF.md).

## 7. Optional Web Companion Routes

Start with `cd web && npm run start`:
- `http://localhost:3000/` — Editorial landing page
- `http://localhost:3000/pitch` — 8-slide BlockFrame pitch deck (`←` / `→` / `Space`)
- `http://localhost:3000/workspace` — Interactive planner, packet tracer (including `PMTUD (Type 2)`), 128-bit firewall auditor, NDP/RA hex builder, and patch map
- `http://localhost:3000/api/health` — Reports `"mode": "live-configured"` when `VIRTAX_API` + `VIRTAX_API_KEY` are set, else `"local-engine"`
