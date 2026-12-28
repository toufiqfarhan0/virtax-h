# vx-ipv6

Every Virtax microVM gets a real **IPv6 address** — with no L2 bridge, Geneve-safe MTU `1450`, inline Neighbor Discovery (RFC 4861), SLAAC Router Advertisements (RFC 4862 / RDNSS), and 128-bit eBPF egress filtering.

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
3. **Exact tap check-order parity** — anti-spoof (allowing `::` strictly for RFC 4862 DAD NS / RS), inline NDP responder, multicast guard (`ff00::/8`), gateway guard (`fe80::1` port 53 DNS only), same-network peer redirect (local tap vs. Geneve UDP/6082), host-service pass-through, cluster node guard, and fail-closed 128-bit egress rules (`MOST_RULES = 32` in Virtax source / `MAX_RULES = 32` in TS mirror).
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

- **Rust workspace (`vx-ipv6-core`):** `14 passed; 0 failed` (`addr`, `egress`, `ndp`, `packet` incl. ICMPv6 Type 2 PMTUD + TCP MSS clamp `1390`).
- **Standalone Virtax patches (`rustc --crate-type lib --edition 2021`):** `ndp.rs`, `ipv6_egress.rs`, and `network_v6.rs` compiled cleanly.
- **CLI smoke (`vx-ipv6`):**
  - `plan virtax-prod-eu 1 3` → `fd1f:b15d:3ec4::/48`, `fd1f:b15d:3ec4:1::/64`, `fe80::1`, `mtu: 1450`.
  - `ndp virtax-prod-eu 1 1` → 32-byte NA & 88-byte RA hex frames, both checksum-verified to `0x0000`.
  - `selftest` → `PASS: vx-ipv6 selftest verified (cluster=fd7e:e758:bbfc::/48, mtu=1450)`.
- **TypeScript parity suite (`web/src/lib/ipv6.test.ts`):** `7 passed; 0 failed` (loads [`tests/vectors/rfc_vectors.json`](tests/vectors/rfc_vectors.json) directly and checks byte-for-byte parity with Rust core).
- **Independent Python wire verifier ([`tests/interop/verify_ndp_frames.py`](tests/interop/verify_ndp_frames.py)):** independently decodes CLI `ndp` output (`NA 32B`, `RA 88B`, `A=1, L=0`, Option 5 MTU `1450`, Option 25 RDNSS `fe80::1`, RFC 4443 checksums = `0x0000`).
- **Live Linux kernel BPF verifier & end-to-end tap proof (`6.18.0-boxd6`, `aya 0.16`, `bpf-linker 0.13.0`):** patched `virtax-worker-ebpf` compiled cleanly with zero warnings and **BOTH** `at_the_machine` and `at_the_ipv6_machine` were **ACCEPTED by the live kernel BPF verifier** on both `91f574d` (`0.1.23`, `1.31s`) and **`v0.1.25` (`b04059eb6`, `12.81s`)**. Attaching `at_the_ipv6_machine` live at `TCX ingress Order::First` on real Virtax `0.1.23` microVM `mch_81ef5be79eeacf3f0dab` (`virtax-xe604e43`, reusing `/sys/fs/bpf/virtax-net` pinned maps) proved **7 µs inline `RS → 88B RA`**, SLAAC autoconfiguration (`fd1f:b15d:3ec4:4000:0:aff:fe40:2/64`), `tentative` cleared, **`ping6` 0% loss** (`0.210 ms` / `0.224 ms` avg), and **HTTP/IPv6 `200 OK` (`vx-ipv6-live-ok`)** (`DBG [19,0,0,19,1,0,18,0]`) — captured verbatim in [`docs/LIVE_EBPF_PROOF.md`](docs/LIVE_EBPF_PROOF.md).
- **Live Virtax 0.1.23 cluster (`virtax-ipv6` on boxd `fra`, kernel `6.18.0-boxd6`, ABI 2):** real busybox microVM `mch_2c79fc0c70916c4d0308` (and automated `verify_live_virtax.sh` rerun `mch_8ab1ffca707431fb48c7`) booted and proved `eth0 mtu 1450` and **`inet6 fe80::aff:fe40:2/64 scope link tentative`** before our eBPF attach — captured verbatim in [`docs/LIVE_PROOF.md`](docs/LIVE_PROOF.md).
- **Browser E2E:** verified live in Chrome across `/`, `/workspace` (all 6 sidebar tabs), `/pitch` (all 8 slides), and `/api/health`.

## Honesty: limitations

- **Live Virtax 0.1.23 cluster proof captured** on our boxd VM (`docs/LIVE_PROOF.md`: `ctl-0` + `worker-0`, `virtax_host.ko` ABI 2, real microVMs `mch_2c79fc0c70916c4d0308` and `mch_8ab1ffca707431fb48c7` showing `eth0 mtu 1450` and `inet6 fe80::aff:fe40:2/64 scope link tentative`).
- **Live end-to-end scope note:** our `at_the_ipv6_machine` classifier attached live via an `aya 0.16` loader reusing `/sys/fs/bpf/virtax-net` pinned maps on the real Virtax `0.1.23` tap (`virtax-xe604e43`), leaving the stock `/usr/local/bin/virtax-worker` binary untouched. The host tap had `arp on` + static IPv6 addresses/neighbor entries configured to answer L3 `ping6` and HTTP/IPv6 requests.
- **Not yet done in this repo:** replacing `/usr/local/bin/virtax-worker` using [`patches/virtax-worker-network-ipv6.patch`](patches/virtax-worker-network-ipv6.patch) and testing multi-node `curl -6` across Geneve UDP/6082 (our boxd cluster is single-node).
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
│   └── vx-ipv6-cli/        # `vx-ipv6` CLI (plan, ndp, trace, selftest)
├── patches/
│   ├── virtax-worker-ebpf-ipv6.patch     # Real diff vs boxd-sh/virtax 91f574d
│   ├── virtax-worker-network-ipv6.patch  # Reference worker/network attach diff
│   ├── worker/ebpf/src/    # ndp.rs, ndp_aya.rs (live-verified), ipv6_egress.rs
│   ├── control/            # network_v6.rs (standalone compiled)
│   ├── proto/              # ipv6_extension.proto
│   └── PATCHES.md
├── docs/
│   ├── SPEC.md
│   ├── LIVE_PROOF.md
│   ├── LIVE_EBPF_PROOF.md
│   ├── RULES_AUDIT.md
│   ├── HACKATHON_GUIDE_AUDIT.md
│   ├── PAIN_POINTS.md
│   ├── OSS_AND_FIELD_RESEARCH.md
│   ├── UPGRADE_PLAN.md
│   ├── DEMO.md
│   └── SUBMISSION.md
├── tests/
│   ├── README.md
│   ├── vectors/rfc_vectors.json
│   ├── interop/verify_ndp_frames.py
│   └── live/verify_live_virtax.sh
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
- Upstream-targeted eBPF patches (`patches/worker/ebpf/**`, `patches/virtax-worker-ebpf-ipv6.patch`): **`GPL-2.0-only`**.
- Core-targeted patches (`patches/control/network_v6.rs`, `patches/virtax-worker-network-ipv6.patch`): **`PolyForm-Noncommercial-1.0.0 AND LicenseRef-Virtax-Small-Company-Exception`**.
