# vx-ipv6

Every Virtax microVM gets a real **IPv6 address** — with no L2 bridge, Geneve-safe MTU `1450`, inline Neighbor Discovery (RFC 4861), SLAAC Router Advertisements (RFC 4862 / RDNSS), and 128-bit eBPF egress filtering — **plus an SRv6 multi-path fabric + RFC 9252 EVPN BGP Prefix-SID layer** (`crates/vx-srv6-fabric/`, live 2-spine failover proof) built in response to `laurci`'s feedback.

Built for the **[virtax holiday hackathon](https://virtax.dev/hackathon/)** (21 December 2026 – 2 January 2027, 23:59 CET). Targets **Virtax Roadmap Item `01 Easier to self-host → IPv6 for machines`**.

Routes: `/` (editorial landing) · `/workspace` (interactive planner, packet tracer, firewall auditor, NDP/RA hex builder, patch map) · `/pitch` (8-slide BlockFrame deck) · `/api/health`.

## Table of contents

- [What it is](#what-it-is)
- [Who it is for](#who-it-is-for)
- [Architecture](#architecture)
- [Hackathon brief & what is new](#hackathon-brief--what-is-new)
- [Proofs & links](#proofs--links)
- [Prerequisites](#prerequisites)
- [Quick start](#quick-start)
- [Verified checks & exact output](#verified-checks--exact-output)
- [SRv6 multi-path fabric & EVPN BGP (`vx-srv6-fabric`)](#srv6-multi-path-fabric--evpn-bgp-vx-srv6-fabric)
- [Measured kernel security matrix (`BPF_PROG_TEST_RUN`)](#measured-kernel-security-matrix-bpf_prog_test_run)
- [Alignment with Virtax internals & `origin/main` (28 Dec 2026)](#alignment-with-virtax-internals--originmain-28-dec-2026)
- [Honesty: limitations](#honesty-limitations)
- [Upstream Virtax integration map](#upstream-virtax-integration-map)
- [Workspace UI](#workspace-ui)
- [Configuration](#configuration)
- [Repository layout](#repository-layout)
- [License](#license)

## What it is

Today, `boxd-sh/virtax` (live-captured on `v0.1.23`, re-verified against **`v0.1.25` `b04059eb6`** where `worker/network/tests/programs.rs:811` still asserts `fn ipv6_is_dropped()`) is IPv4-only across its control plane and eBPF dataplane:

- `control/bin/src/network.rs` — `block_of` parses `std::net::Ipv4Addr` (32-bit) only.
- `worker/ebpf/src/arp.rs` — responds to IPv4 ARP (`0x0806`) only.
- `worker/ebpf/src/dhcp.rs` — responds to DHCPv4 (UDP 67/68) only.
- `worker/ebpf/src/egress.rs` — `within(Address, Block)` matches 32-bit masks only.
- `machine/proto/virtax/machine/machine.proto` — carries no IPv6 CIDR, link-local, or `AAAA` fields.

`vx-ipv6` closes that gap cleanly while preserving Virtax's exact routed-tap architecture:

1. **Deterministic RFC 4193 ULA addressing** — `/48` cluster prefix → `/64` tenant network → `/128` EUI-64 machine address + matching `fe80::` link-local + RFC 4291 solicited-node multicast (`ff02::1:ffXX:XXXX` / `33:33:ff:XX:XX:XX`).
2. **Inline ICMPv6 Neighbor Discovery & SLAAC** — synthesizes 32-byte Neighbor Advertisements (`R=1, S=1, O=1`) and 88-byte Router Advertisements (`A=1, L=0` no-bridge routed tap, Option 5 MTU `1450`, Option 25 RDNSS `fe80::1`), with RFC 4443 pseudo-header checksums verified to fold to `0x0000`.
3. **Exact tap check-order parity** — anti-spoof (allowing `::` strictly for RFC 4862 DAD NS, RS, or RFC 3810 MLDv2), inline NDP responder, rogue-RA/Redirect guard, multicast guard, gateway guard (`fe80::1` / tenant `::1` DNS `:53` + ICMPv6 Echo), same-network peer redirect (local tap vs. Geneve UDP/6082), host-service pass-through, cluster node guard, and fail-closed 128-bit egress rules (`MOST_RULES = 32` in Virtax source / `MAX_RULES = 32` in TS mirror).
4. **Standalone Virtax patch modules** — `patches/worker/ebpf/src/ndp.rs`, `patches/worker/ebpf/src/ipv6_egress.rs`, `patches/control/network_v6.rs`, and `patches/proto/ipv6_extension.proto`, each compiled standalone with `rustc`.
5. **Interactive frontend + BlockFrame pitch deck** — pure Next.js 15 app sharing the exact TypeScript mirror of `vx-ipv6-core` (no logo icon, no favicon, no mock metrics).

## Who it is for

- **Virtax operators & maintainers** implementing `01 Easier to self-host → IPv6 for machines`.
- **Network engineers** designing dual-stack microVM clusters over Geneve UDP/6082 (understanding why RA MTU must be `1450`, why TCP MSS clamps to `1390`, why ICMPv6 Type 2 PMTUD must pass, why `L=0` avoids bridges, and why allowlists require `deny ::/0`).
- **Hackathon judges** evaluating reproducible systems code with live Virtax 0.1.23 receipts and zero fabricated benchmarks.

## Architecture

```mermaid
flowchart TD
    Guest["OCI microVM (eth0, MTU 1450)"] -->|"NS / RS / IPv6"| Tap["eBPF Tap (Order::First)"]
    Tap --> AntiSpoof["1. Anti-Spoof (DAD :: allowed)"]
    AntiSpoof --> NDP["2. Inline NDP / SLAAC (NA 32B / RA 88B)"]
    NDP --> PMTUD["3. PMTUD (Type 2) + MSS 1390"]
    PMTUD --> Isolation{"4. Destination Check"}
    Isolation -->|"fe80::1:53"| DNS["Gateway DNS Only"]
    Isolation -->|"Same Net"| Geneve["Geneve UDP/6082"]
    Isolation -->|"Other Net / Node"| Drop["DROP (TC_ACT_SHOT)"]
    Isolation -->|"External IPv6"| Egress["5. 128-bit Egress (MAX_RULES=32)"]
```

```mermaid
sequenceDiagram
    participant VM as Guest microVM (eth0)
    participant EBPF as Worker Tap eBPF (ndp.rs)
    participant CTRL as virtax-control (network_v6.rs)
    CTRL->>EBPF: Assign /64 prefix, /128 ULA & EUI-64 MAC (no bridge)
    VM->>EBPF: Neighbor Solicitation (src ::, DAD probe)
    EBPF-->>VM: Neighbor Advertisement (32B, R=1,S=1,O=1, csum=0)
    VM->>EBPF: Router Solicitation (dst ff02::2)
    EBPF-->>VM: Router Advertisement (88B, A=1,L=0, MTU 1450, RDNSS fe80::1)
    VM->>EBPF: Outbound TCP SYN (MSS 1440)
    EBPF->>EBPF: Clamp MSS to 1390 & check 128-bit egress rules
```

## Hackathon brief & what is new

Everything in this repository was built during the **Virtax Holiday Hackathon (21 Dec 2026 – 2 Jan 2027, 23:59 CET)** with zero prior project code imported.

| Hackathon rule | How `vx-ipv6` satisfies it |
| --- | --- |
| Public repo + README (what it does, how to run, what is new) | This file + `docs/SPEC.md` + `docs/SUBMISSION.md` |
| Built during hackathon | Net-new Rust workspace, Virtax patch modules, CLI, CI, and Next.js app |
| Deep Virtax engineering | Maps directly onto `worker/ebpf`, `control/bin/src/network.rs`, and `machine/proto` |
| Video ≤ 3 minutes | Shot list in [`docs/DEMO.md`](docs/DEMO.md) (2:45 target) |
| Honest claims | Explicit separation between locally verified checks and Linux KVM checks |

## Proofs & links

Screenshots captured live from the running warm monochrome stone web app (`/` and `/workspace` — pitch deck/slides intentionally excluded).

### Landing — Stock Virtax 0.1.23 vs. Live `at_the_ipv6_machine`
| Stock Virtax `0.1.23` (`tentative`) | With `vx-ipv6` (Dual-Stack) |
| --- | --- |
| ![vx-ipv6 hero showing stock Virtax 0.1.23 eth0 stuck in tentative](assets/screenshots/hero-before.png) | ![vx-ipv6 hero showing live TCX proof mch_81ef5be79eeacf3f0dab](assets/screenshots/hero-after.png) |

### Packet Pipeline & Live Verifier Receipts
| eBPF Tap Pipeline (`03 PMTUD & MSS`) | Live eBPF `RS → RA` / `ping6` / HTTPv6 Receipt |
| --- | --- |
| ![vx-ipv6 6-stage eBPF packet pipeline highlighting PMTUD and MSS 1390](assets/screenshots/pipeline-pmtud.png) | ![vx-ipv6 verbatim live eBPF RS to RA SLAAC ping6 and HTTPv6 receipt](assets/screenshots/proofs-bpf.png) |

### Interactive Workspace (`/workspace`)
| eBPF Tap Packet Tracer (`PMTUD Type 2`) | NDP & RA Frame Builder (`32B NA / 88B RA`) |
| --- | --- |
| ![vx-ipv6 workspace eBPF tap packet tracer](assets/screenshots/workspace-tracer.png) | ![vx-ipv6 workspace NDP and RA hex frame builder](assets/screenshots/workspace-ndp.png) |

### All Proof Artifacts & Reference Links

| Category | Link |
| --- | --- |
| **SRv6 Active-Active ECMP, EVPN BGP & BPF Proof** | [`docs/SRV6_FABRIC_PROOF.md`](docs/SRV6_FABRIC_PROOF.md) + [`patches/virtax-fabric-srv6.patch`](patches/virtax-fabric-srv6.patch) + [`tests/bpf_srv6_test_run/`](tests/bpf_srv6_test_run/) + [`tests/live/verify_srv6_multipath.sh`](tests/live/verify_srv6_multipath.sh) |
| **Live Hardened + Bulk + Point-Fork Proof** | [`docs/LIVE_HARDENED_PROOF.md`](docs/LIVE_HARDENED_PROOF.md) |
| **Kernel `BPF_PROG_TEST_RUN` Matrix (28/28)** | [`docs/BPF_TEST_RUN_PROOF.md`](docs/BPF_TEST_RUN_PROOF.md) + [`tests/bpf_test_run/src/main.rs`](tests/bpf_test_run/src/main.rs) |
| **Submission Copy Draft (≤ 3,000 chars)** | [`docs/SUBMISSION.md`](docs/SUBMISSION.md) |
| **Live MicroVM + IPv6 Gap Proof** | [`docs/LIVE_PROOF.md`](docs/LIVE_PROOF.md) |
| **Live eBPF `RS → RA` / `ping6` / HTTPv6 Proof** | [`docs/LIVE_EBPF_PROOF.md`](docs/LIVE_EBPF_PROOF.md) |
| **Upstream eBPF Classifier Patch** | [`patches/virtax-worker-ebpf-ipv6.patch`](patches/virtax-worker-ebpf-ipv6.patch) + [`patches/worker/ebpf/src/ndp_aya.rs`](patches/worker/ebpf/src/ndp_aya.rs) |
| **Reference `worker/network` Attach Patch** | [`patches/virtax-worker-network-ipv6.patch`](patches/virtax-worker-network-ipv6.patch) |
| **Full Upstream Integration Map** | [`patches/PATCHES.md`](patches/PATCHES.md) |
| **Technical Spec** | [`docs/SPEC.md`](docs/SPEC.md) |
| **Python RFC 4861/4443 Wire Verifier** | [`tests/interop/verify_ndp_frames.py`](tests/interop/verify_ndp_frames.py) |
| **Live Virtax Verification Script** | [`tests/live/verify_live_virtax.sh`](tests/live/verify_live_virtax.sh) |
| **Shared RFC Test Vectors** | [`tests/vectors/rfc_vectors.json`](tests/vectors/rfc_vectors.json) |
| **Test Suite (Judge Guide)** | [`tests/README.md`](tests/README.md) |
| **Rules Audit (All 11 Rules)** | [`docs/RULES_AUDIT.md`](docs/RULES_AUDIT.md) |
| **Starter Pack Guide Audit** | [`docs/HACKATHON_GUIDE_AUDIT.md`](docs/HACKATHON_GUIDE_AUDIT.md) |
| **Real IPv6 Pain Points** | [`docs/PAIN_POINTS.md`](docs/PAIN_POINTS.md) |
| **OSS & Field Research** | [`docs/OSS_AND_FIELD_RESEARCH.md`](docs/OSS_AND_FIELD_RESEARCH.md) |
| **Demo Script (2:45)** | [`docs/DEMO.md`](docs/DEMO.md) |
| **KVM CI Probe** | [`.github/workflows/verify-kvm.yml`](.github/workflows/verify-kvm.yml) |
| **Upstream Virtax / Roadmap / Hackathon** | [boxd-sh/virtax](https://github.com/boxd-sh/virtax) · [Roadmap](https://virtax.dev/roadmap/) · [Hackathon](https://virtax.dev/hackathon/) · [Submit](https://virtax.dev/hackathon/submit/) |

## Prerequisites

- **Rust** 1.80+ (`cargo test`, `rustc` — verified with `rustc 1.98.1` on Windows)
- **Node.js** 22+ & `npm` (for `web/` tests, typecheck, build, and live UI)
- **Optional for live cluster dataplane tests:** Linux x86-64 or arm64 host with `/dev/kvm` and kernel ≥ 6.17 (see `.github/workflows/verify-kvm.yml`)

## Quick start

```bash
# 1. Run all Rust tests, CLI proof, and standalone Virtax patch compile checks
cargo test --workspace
cargo run --quiet --bin vx-ipv6 -- plan virtax-prod-eu 1 3
cargo run --quiet --bin vx-ipv6 -- ndp virtax-prod-eu 1 1
cargo run --quiet --bin vx-ipv6 -- trace deny 2606:4700:4700::1111 443
cargo run --quiet --bin vx-ipv6 -- selftest

# 2. Verify standalone Virtax patch modules compile cleanly
rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/ndp.rs -o /tmp/ndp.rlib
rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/ipv6_egress.rs -o /tmp/ipv6_egress.rlib
rustc --crate-type lib --edition 2021 patches/worker/ebpf/src/srv6_fabric.rs -o /tmp/srv6_fabric.rlib
rustc --crate-type lib --edition 2021 patches/control/network_v6.rs -o /tmp/network_v6.rlib

# 3. Copy env template (optional live Virtax API settings)
cp .env.example .env
cp .env.example web/.env.local

# 4. Run web tests, typecheck, build, and start locally
cd web
npm install
npm test
npm run typecheck
npm run build
npm run start
```

On Windows PowerShell, run the entire pipeline in one command:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1
```

Open:
- Landing: `http://localhost:3000/`
- Workspace: `http://localhost:3000/workspace`
- Pitch deck: `http://localhost:3000/pitch`
- Health check: `http://localhost:3000/api/health`

## Verified checks & exact output

All results below come directly from local execution:

- **Rust workspace (`vx-ipv6-core` + `vx-srv6-fabric`):** **`18 passed; 0 failed`** (`14` in `vx-ipv6-core`: `addr`, `egress`, `ndp`, `packet` incl. ICMPv6 Type 2 PMTUD + TCP MSS clamp `1390`; `4` in `vx-srv6-fabric`: RFC 8986 SIDs, RFC 8754 SRH + MTU/MSS budget, RFC 9252 BGP Attr Type 40, `MOST_WAYS = 8` ECMP + failover).
- **Standalone Virtax patches (`rustc --crate-type lib --edition 2021`):** `ndp.rs`, `ipv6_egress.rs`, `srv6_fabric.rs`, and `network_v6.rs` compiled cleanly.
- **CLI smoke (`vx-ipv6`):**
  - `plan virtax-prod-eu 1 3` → `fd1f:b15d:3ec4::/48`, `fd1f:b15d:3ec4:1::/64`, `fe80::1`, `mtu: 1450`.
  - `ndp virtax-prod-eu 1 1` → 32-byte NA & 88-byte RA hex frames, both checksum-verified to `0x0000`.
  - `selftest` → `PASS: vx-ipv6 selftest verified (cluster=fd7e:e758:bbfc::/48, mtu=1450)`.
- **TypeScript parity suite (`web/src/lib/ipv6.test.ts`):** `7 passed; 0 failed` (loads [`tests/vectors/rfc_vectors.json`](tests/vectors/rfc_vectors.json) directly and checks byte-for-byte parity with Rust core).
- **Independent Python wire verifier ([`tests/interop/verify_ndp_frames.py`](tests/interop/verify_ndp_frames.py)):** independently decodes CLI `ndp` output (`NA 32B`, `RA 88B`, `A=1, L=0`, Option 5 MTU `1450`, Option 25 RDNSS `fe80::1`, RFC 4443 checksums = `0x0000`).
- **Measured `BPF_PROG_TEST_RUN` kernel security matrix (`v0.1.25`, `6.18.0-boxd6`):** **28/28** real adversarial assertions executed straight inside the Linux kernel (`78–79 ns/pkt` IPv4/ARP pass-through, `97–322 ns/pkt` security drops, `2,180 ns` inline `RS → 88B RA`, `2,090 ns` `NS → 32B NA`, `670–790 ns` bounded-TLV TCP SYN MSS `1440 → 1390` clamp incl. odd-aligned 1-`NOP` offset with csum `0x0000`) — [`docs/BPF_TEST_RUN_PROOF.md`](docs/BPF_TEST_RUN_PROOF.md).
- **Live hardened tap proof (`mch_444c86b89f2b672d8636`, `virtax-xe76669d`):** **7 µs** inline `RS → 88B RA`, **133,200 B bulk HTTP/IPv6** exact SHA-256 match (`options [mss 1390]` natively from guest MTU `1450`), live kernel drops on `fe80::1:22`, `::1:8095`, and node-guard `fd00:99::1:443` (`VX_REASONS` verified), plus **live point-fork proof** confirming Virtax re-keys MAC/IPv4 (`02:00:0a:40:00:02 → 03`) so EUI-64 IPv6 stays collision-free (**0 leftover resources**) — [`docs/LIVE_HARDENED_PROOF.md`](docs/LIVE_HARDENED_PROOF.md).
- **Live Linux kernel BPF verifier & initial tap proof (`6.18.0-boxd6`, `aya 0.16`, `bpf-linker 0.13.0`):** patched `virtax-worker-ebpf` compiled cleanly with zero warnings (`1.31s` on `91f574d`; `12.81s` cold / `1.66s` incremental on **`v0.1.25` `b04059eb6`**) and **BOTH** `at_the_machine` and `at_the_ipv6_machine` were **ACCEPTED by the live kernel BPF verifier** — [`docs/LIVE_EBPF_PROOF.md`](docs/LIVE_EBPF_PROOF.md) & [`docs/BPF_TEST_RUN_PROOF.md`](docs/BPF_TEST_RUN_PROOF.md).
- **Live Virtax 0.1.23 cluster (`virtax-ipv6` on boxd `fra`, kernel `6.18.0-boxd6`, ABI 2):** real busybox microVM `mch_2c79fc0c70916c4d0308` (and automated `verify_live_virtax.sh` rerun `mch_8ab1ffca707431fb48c7`) booted and proved `eth0 mtu 1450` and **`inet6 fe80::aff:fe40:2/64 scope link tentative`** before our eBPF attach — captured verbatim in [`docs/LIVE_PROOF.md`](docs/LIVE_PROOF.md).
- **Browser E2E:** verified live in Chrome across `/`, `/workspace` (all 6 sidebar tabs), `/pitch` (all 8 slides), and `/api/health`.

## SRv6 multi-path fabric & EVPN BGP (`vx-srv6-fabric`)

Built directly from **`laurci`'s** live feedback on 28 Dec 2026 (*"check out srv6 / i would love to have multi-path fabric for the network / maybe even on top of the EVPN bgb announcer"*):

- **Design recommendation — `End.DT46` default + `End.DT6`/`End.DX4` fallback:** `crates/vx-srv6-fabric/src/sid.rs` allocates deterministic 128-bit SIDs (48b cluster block / 16b worker / 8b behavior / 24b VNI / 32b arg) with verified IANA codes (`End.X=5`, `End.DT6=18`, `End.DT4=19`, `End.DT46=20`). On `6.18.0-boxd6`, `CONFIG_NET_VRF` is absent (`ip link add ... type vrf` fails), so our live dual-stack lab ran **`End.DT6 table 254`** + **`End.DX4 nh4`**.
- **Exact MTU/MSS match:** RFC 8754 2-SID SRH over a `1500 B` underlay gives `1500 − 40 − 8 − 32 = 1420 B` inner MTU → **`1360 B` IPv6 TCP MSS**, matching Virtax's existing `1360` public-port ingress default.
- **1. Live active-active 2-spine ECMP + dual-stack ([`docs/SRV6_FABRIC_PROOF.md`](docs/SRV6_FABRIC_PROOF.md)):** 6 isolated netns (`V6_ECMP_MODE=native_nexthop_via_multipath`, `V4_ECMP_MODE=native_lwt_multipath`, spine tag `0x01` matching `action End`) verified **`40/40` IPv6** (`spine-a`: `273 pkts` / `spine-b`: `250 pkts`), **`40/40` IPv4-in-SRv6** (`247` / `273`), `RT6 (len=4, type=4, segleft=1 → 0)`, `options [mss 1360]`, live failover (`spine-a` delta `0`, `spine-b` `+30 pkts`, `0%` loss, `133,210 B` SHA-256 match on both families), and `NONE` leftover netns.
- **2. Real `boxd-sh/virtax` `v0.1.25` `fabric/` EVPN BGP patch ([`patches/virtax-fabric-srv6.patch`](patches/virtax-fabric-srv6.patch)):** adds RFC 9252 `PREFIX_SID = 40` (`0xC0`/`0xD0`, skipping unknown TLVs, RFC 7606 withdraw) + `wire::announce_srv6()` → **`202 passed; 0 failed; 2 ignored`** incl. real loopback TCP `UPDATE` transport.
- **3. Wired `at_the_srv6_fabric` eBPF classifier ([`tests/bpf_srv6_test_run/`](tests/bpf_srv6_test_run/)):** compiles in **`1.68s` (0 warnings)** on `v0.1.25` `bpfel-unknown-none` and passes **`13/13` Linux `BPF_PROG_TEST_RUN`** (`41 ns` IPv4 bypass, `77 ns` SRH accept, **`way0=31 / way1=33`** across 64 RFC 8200 flow labels, `71–73 ns` drops incl. `last_entry=255` overflow guard, `20/20` in-kernel failover to `way=1`).

## Measured kernel security matrix (`BPF_PROG_TEST_RUN`)

Executed straight inside Linux `6.18.0-boxd6` against the hardened `v0.1.25` (`b04059eb6`) `at_the_ipv6_machine` ELF (`tests/bpf_test_run/` — isolated in-memory maps, `repeat = 1000` for pass/drop latency):

| Check | Frame / Scenario | Verdict | Kernel Time |
| --- | --- | --- | --- |
| Zero-touch fallback | IPv4 (`0x0800`) / ARP (`0x0806`) | `TCX_NEXT(-1)` | `78–79 ns/pkt` |
| Anti-spoof (L2) | Spoofed source MAC (`02:de:ad:be:ef:01`) | `TC_ACT_SHOT(2)` | `97 ns/pkt` |
| Anti-spoof (L3) | Spoofed IPv6 / `::` TCP / `::` NS node / ext NS | `TC_ACT_SHOT(2)` | `217–281 ns/pkt` |
| Rogue / ext-hdr guard | Rogue RA, Redirect, `R=1` NA, Frag hdr, bad MC | `TC_ACT_SHOT(2)` | `183–244 ns/pkt` |
| DAD / PMTUD / MLDv2 / DNS | DAD NS (`::`), Type 2, HBH MLDv2 `ff02::16`, `:53` | `TC_ACT_OK(0)` | `201–327 ns/pkt` |
| Gateway guard | `fe80::1:22` & tenant `::1:22` SSH | `TC_ACT_SHOT(2)` | `256 ns/pkt` |
| Node guard | `fd00:99::1:443` (`VX_NODES6`) | `TC_ACT_SHOT(2)` | `277 ns/pkt` |
| Fail-closed egress | `EGRESS_UNSET` / `EGRESS_NONE` / `Rules` deny `:80` | `TC_ACT_SHOT(2)` | `228–322 ns/pkt` |
| TCP SYN MSS clamp | `1440 → 1390` (even, 2-`NOP`, 1-`NOP` odd, csum `0x0000`) | `TC_ACT_OK(0)` | `670–790 ns/pkt` |
| Inline NDP NA | `NS` → `86 B` (`32 B NA`, `R=1,S=1,O=1`, `csum 0x0000`) | `TC_ACT_REDIRECT(7)` | `2,090 ns/pkt` |
| Inline SLAAC RA | `RS` → `142 B` (`88 B RA`, `A=1,L=0`, `MTU 1450`, `RDNSS`) | `TC_ACT_REDIRECT(7)` | `2,180 ns/pkt` |

Full verbatim output: [`docs/BPF_TEST_RUN_PROOF.md`](docs/BPF_TEST_RUN_PROOF.md).

## Alignment with Virtax internals & `origin/main` (28 Dec 2026)

| Upstream Detail (`docs.virtax.dev` / `origin/main`) | How `vx-ipv6` Matches / Notes It |
| --- | --- |
| `worker/network/tests/programs.rs:811` (`v0.1.25`) | Still asserts `fn ipv6_is_dropped()` — guest microVM IPv6 remains open |
| `origin/main` `#74` (`f65259230`) | Upstream keeps host-generated IPv6 off taps; our `at_the_ipv6_machine` handles RS/NS inline in eBPF (no host RA daemon) |
| `origin/main` `#2776` & `#2282` | Upstream added ingress IPv6 ranges & UDP IPv6 DNS upstream calls — complementary to guest IPv6 dataplane |
| `docs.virtax.dev/internals/ingress.md` | Public-port TCP SYN MSS defaults to **`1360`** (external `Packet Too Big` stops at public IP); internal Geneve MTU `1450` gives **`1390`** (`1450 - 40 - 20`) |
| `docs.virtax.dev/internals/machine-network.md` | Worker NAT uses `ip virtax-net` (IPv4-only nftables); dual-stack NAT66 requires `inet`/`ip6 virtax-net` |
| `docs.virtax.dev/concepts/networks.md:107` | Internal gateway DNS currently returns NODATA for `AAAA` (additive contract in `patches/proto/ipv6_extension.proto`) |
| `origin/main` `#2799` (point-fork safety) | Verified live (`mch_afd4c9a3173fafe4ae86` → `mch_c808d1a00e1f4729c5fd`): Virtax assigns fresh MAC/IPv4 on `--point` fork, keeping EUI-64 IPv6 collision-free |

## Honesty: limitations

- **Live Virtax 0.1.23 cluster proof captured** on our boxd VM (`docs/LIVE_PROOF.md`: `ctl-0` + `worker-0`, `virtax_host.ko` ABI 2, real microVMs `mch_2c79fc0c70916c4d0308` and `mch_8ab1ffca707431fb48c7` showing `eth0 mtu 1450` and `inet6 fe80::aff:fe40:2/64 scope link tentative`).
- **Live end-to-end scope note:** our `at_the_ipv6_machine` classifier attached live via an `aya 0.16` loader reusing `/sys/fs/bpf/virtax-net` pinned maps on real Virtax `0.1.23` taps (`virtax-xe604e43` and `virtax-xe76669d`), leaving the stock `/usr/local/bin/virtax-worker` binary untouched. The host tap had `arp on` + static IPv6 addresses/neighbor entries configured to answer L3 `ping6` and HTTP/IPv6 requests.
- **Not yet done in this repo:** replacing `/usr/local/bin/virtax-worker` using [`patches/virtax-worker-network-ipv6.patch`](patches/virtax-worker-network-ipv6.patch), testing multi-node `curl -6` across Geneve UDP/6082 (our boxd cluster is single-node), and peering [`patches/virtax-fabric-srv6.patch`](patches/virtax-fabric-srv6.patch) against an external ToR switch (it is verified by `202/202` `virtax-fabric` unit tests + loopback TCP `UPDATE` transport; live SRv6 active-active ECMP ran across 6 Linux netns using `End.DT6` + `End.DX4` since `6.18.0-boxd6` lacks `CONFIG_NET_VRF`).
- `virtax-install` on `6.18.0-boxd6` initially reported a netns probe error on `ingress-0` (`setting the network namespace "vx-ingress" failed: Invalid argument`), though `virtax-ingress` was active on `10.255.255.250:7402` and re-running upstream's exact probe (`sudo -n ss -N vx-ingress -ltnp`) later returned exit `0` — so no upstream bug issue was filed.
- The `/workspace` UI runs the deterministic local TypeScript mirror of `vx-ipv6-core` (same byte-for-byte output as Rust). `/api/health` honestly reports `mode: "live-configured"` when `VIRTAX_API` and `VIRTAX_API_KEY` are set, else `"local-engine"`.
- The protobuf file (`patches/proto/ipv6_extension.proto`) is an additive contract and not yet wired into `virtax-control` Raft consensus.

## Upstream Virtax integration map

See [`patches/PATCHES.md`](patches/PATCHES.md) for full details:

| Upstream File (`boxd-sh/virtax` `v0.1.25`) | `vx-ipv6` Module |
| --- | --- |
| `worker/ebpf/src/arp.rs` | `patches/worker/ebpf/src/ndp.rs` |
| `worker/ebpf/src/dhcp.rs` | `crates/vx-ipv6-core/src/ndp.rs` |
| `worker/ebpf/src/egress.rs` | `patches/worker/ebpf/src/ipv6_egress.rs` |
| `control/bin/src/network.rs` | `patches/control/network_v6.rs` |
| `machine/proto/virtax/machine/machine.proto` | `patches/proto/ipv6_extension.proto` |

## Workspace UI

Warm monochrome stone palette (`#F8F7F4` / `#F1EFEA` / `#ECEAE3` surfaces, `#1E2024` slate-graphite ink — zero stark `#FFFFFF` or `#000000`) shared across `/`, `/workspace`, and `/pitch`:

- **No logo icon and no favicon** — pure typographic `vx-ipv6` wordmark.
- **Typography:** `Space Grotesk` (display), `Inter` (body), `JetBrains Mono` (IPv6 hex/CIDR/CLI).
- **Pitch deck (`/pitch`):** 8-slide BlockFrame layout with keyboard (`←` / `→` / `Space`) controls, matching the shared navbar and warm stone background.
- **Workspace (`/workspace`):** Sidebar navigation across `Overview`, `Addressing`, `Packet Tracer`, `Egress Rules`, `NDP & Frames`, and `Virtax Patches`.

## Configuration

Copy `.env.example` to `.env` (and `web/.env.local`):

| Variable | Purpose | Default |
| --- | --- | --- |
| `VIRTAX_API` | Optional live Virtax control API URL | *(empty — offline engine)* |
| `VIRTAX_API_KEY` | Optional live Virtax bearer token | *(empty)* |
| `NEXT_PUBLIC_DEFAULT_CLUSTER_SEED` | Default RFC 4193 ULA seed in UI | `virtax-prod-eu` |

Never commit `.env` or `web/.env.local`.

## Repository layout

```text
├── Cargo.toml
├── LICENSE
├── LICENSING.md            # SPDX split matching boxd-sh/virtax REUSE.toml (v0.1.25)
├── .env.example
├── assets/
│   └── screenshots/        # Verified landing & workspace screenshots (no /pitch slides)
├── crates/
│   ├── vx-ipv6-core/       # Pure Rust IPv6 addr, NDP/SLAAC, egress, tap engine + 14 tests
│   ├── vx-ipv6-cli/        # `vx-ipv6` CLI (plan, ndp, trace, selftest)
│   └── vx-srv6-fabric/     # RFC 8986 SIDs, RFC 8754 SRH, RFC 9252 BGP Attr 40, MOST_WAYS=8 + 4 tests
├── patches/
│   ├── virtax-worker-ebpf-ipv6.patch     # Real diff vs boxd-sh/virtax 91f574d
│   ├── virtax-worker-network-ipv6.patch  # Reference worker/network attach diff
│   ├── virtax-fabric-srv6.patch          # Real v0.1.25 fabric/ RFC 9252 Attr 40 diff (202/202)
│   ├── worker/ebpf/src/    # ndp.rs, ndp_aya.rs, ipv6_egress.rs, srv6_fabric.rs
│   ├── control/            # network_v6.rs (standalone compiled)
│   ├── proto/              # ipv6_extension.proto
│   └── PATCHES.md
├── docs/
│   ├── SPEC.md
│   ├── BPF_TEST_RUN_PROOF.md
│   ├── LIVE_PROOF.md
│   ├── LIVE_EBPF_PROOF.md
│   ├── LIVE_HARDENED_PROOF.md
│   ├── SRV6_FABRIC_PROOF.md
│   ├── RULES_AUDIT.md
│   ├── HACKATHON_GUIDE_AUDIT.md
│   ├── PAIN_POINTS.md
│   ├── OSS_AND_FIELD_RESEARCH.md
│   ├── UPGRADE_PLAN.md
│   ├── DEMO.md
│   └── SUBMISSION.md
├── tests/
│   ├── README.md
│   ├── bpf_test_run/       # 28-case Linux BPF_PROG_TEST_RUN (at_the_ipv6_machine)
│   ├── bpf_srv6_test_run/  # 13-case Linux BPF_PROG_TEST_RUN (at_the_srv6_fabric)
│   ├── vectors/rfc_vectors.json
│   ├── interop/verify_ndp_frames.py
│   └── live/
│       ├── verify_live_virtax.sh
│       └── verify_srv6_multipath.sh
├── scripts/
│   ├── verify-all.ps1
│   └── setup-boxd-virtax.sh
├── .github/workflows/
│   ├── ci.yml
│   └── verify-kvm.yml
└── web/                    # Next.js 15 Landing (/), Workspace (/workspace), Pitch (/pitch)
    └── src/
        ├── app/
        ├── components/
        └── lib/            # ipv6.ts + ipv6.test.ts (7 tests)
```

## License

Dual-context licensing aligned with `boxd-sh/virtax` `v0.1.25` `REUSE.toml` — see [`LICENSING.md`](LICENSING.md):

- Original standalone code (`crates/`, `web/`, `tests/`, `scripts/`, `docs/`, `patches/proto/ipv6_extension.proto`): **`Apache-2.0`** ([`LICENSE`](LICENSE)).
- Upstream-targeted eBPF patches (`patches/worker/ebpf/**`, `patches/virtax-worker-ebpf-ipv6.patch`, incl. `srv6_fabric.rs`): **`GPL-2.0-only`**.
- Core-targeted patches (`patches/control/network_v6.rs`, `patches/virtax-worker-network-ipv6.patch`, `patches/virtax-fabric-srv6.patch`): **`PolyForm-Noncommercial-1.0.0 AND LicenseRef-Virtax-Small-Company-Exception`**.
