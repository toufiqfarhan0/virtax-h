# 3-Minute Demo Video Script (`vx-ipv6`)

Target length: **2:45** (strictly under the 3:00 cap — judges explicitly do **not** run submitted code for security reasons, so this video is your primary proof).

## Pre-Recording Checklist
- Production UI running (`cd web && npm run start`) on `http://localhost:3000`.
- Terminal font 15–16 pt, clean desktop, notifications muted.
- Pre-open tabs: `/pitch`, `/`, `/workspace`.
- Keep `docs/LIVE_PROOF.md` and `docs/LIVE_EBPF_PROOF.md` ready in editor/terminal.

## Shot List & Narration (226 spoken words ≈ 94s pure speech at 145 WPM + live pauses ≈ 2:45)

1. **0:00 – 0:25 | Hook: Live Smoking Gun on Virtax 0.1.23**
   - *Show:* `docs/LIVE_PROOF.md` (or `/` Live Finding section showing `mch_8ab1ffca707431fb48c7`).
   - *Say:* "Boot any stock Virtax 0.1.23 microVM and run `ip addr`. `eth0` already runs MTU 1450 — and its IPv6 address stays stuck in `tentative` forever because `worker/ebpf/src/machine.rs` drops every non-IPv4 packet. That's Roadmap Item 01: IPv6 for machines."
2. **0:25 – 0:55 | Pitch Context & Workspace (`/pitch` → `/workspace`)**
   - *Show:* `/pitch` slides 1–2 (problem + architecture), then click `/workspace` → **Addressing**.
   - *Say:* "`vx-ipv6` adds dual-stack IPv6 without introducing an L2 bridge. From one cluster seed, `vx-ipv6-core` deterministically derives the RFC 4193 `/48`, `/64` tenant prefix, EUI-64 `/128` ULA, `fe80::` link-local, and solicited-node multicast."
3. **0:55 – 1:40 | Real Tap Decisions & Failure Modes (`/workspace`)**
   - *Show:* **Packet Tracer** — click: (a) DAD NS from `::` → `REPLY NA`, (b) `PMTUD (Type 2)` → `PASS`, (c) same-network remote worker → `REDIRECT Geneve UDP/6082 (MTU 1450)`, (d) `fe80::1:22` → `DROP`, (e) `fe80::1:53` → `PASS`. Then flash **Egress Rules** (`deny ::/0` catch-all warning + `MAX_RULES = 32`).
   - *Say:* "This matches Virtax's exact tap check order: DAD `::` is allowed only for NS/RS, ICMPv6 Type 2 Packet Too Big passes so Geneve MTU 1450 never black-holes connections, TCP MSS clamps to 1390, and allowlists warn if the trailing `deny ::/0` catch-all is missing."
4. **1:40 – 2:20 | Live Kernel BPF Verifier Proof + Local Tests**
   - *Show:* `docs/LIVE_EBPF_PROOF.md` + `patches/virtax-worker-ebpf-ipv6.patch`, then terminal running `cargo test --workspace` (`14 passed; 0 failed`) and `cargo run --quiet --bin vx-ipv6 -- selftest`.
   - *Say:* "We didn't stop at a simulator. We patched upstream `boxd-sh/virtax` `91f574d` and loaded it through the real Linux `6.18.0-boxd6` kernel BPF verifier using `aya 0.16`. The verifier caught two real bugs — an unbounded checksum carry loop and hitting the 512-byte call stack inside `at_the_machine` — so we replaced the loop with a 2-step fold and split out companion `at_the_ipv6_machine`. Both classifiers passed the live verifier."
5. **2:20 – 2:45 | Honest Scope & Reproducibility**
   - *Show:* `README.md` top + `scripts/verify-all.ps1` + GitHub repo URL.
   - *Say:* "14 Rust tests, 6 TypeScript parity tests, 3 standalone Virtax patch compiles, a live 0.1.23 microVM capture, and a live `6.18.0-boxd6` BPF verifier pass — all reproducible in 60 seconds. The remaining step is wiring `at_the_ipv6_machine` into `worker/network/src/network.rs` for live `curl -6` across Geneve. Thanks for watching."

## Backup Plan If Anything Stalls Live
- Do not debug on camera for more than 10 seconds. Show `docs/LIVE_PROOF.md`, `docs/LIVE_EBPF_PROOF.md`, and the passing `scripts/verify-all.ps1` output, then continue.

## Judge Q&A Cheat Lines (If Asked Live)
- *"What is verified vs. not yet done?"* — Verified: 14/14 Rust, 6/6 TS parity, 3/3 standalone `rustc` patch builds, live Virtax 0.1.23 `tentative` microVM receipt, live `6.18.0-boxd6` BPF verifier acceptance of both `at_the_machine` and `at_the_ipv6_machine`. Not yet done: replacing `/usr/local/bin/virtax-worker` to observe live `curl -6` over Geneve UDP/6082.
- *"Why a companion TC classifier?"* — `at_the_machine` already consumes `464` of the `512`-byte BPF call stack on `6.18.0-boxd6`; adding inline IPv6 pushed it to `784` bytes, so splitting `at_the_ipv6_machine` matches upstream's own `at_the_connected_machine` pattern.
