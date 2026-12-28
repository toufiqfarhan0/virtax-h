# 3-Minute Demo Video Script (`vx-ipv6`)

Target length: **2:45** (strictly under the 3:00 cap — judges explicitly do **not** run submitted code for security reasons, so this video is your primary proof).

## Pre-Recording Checklist
- Production UI running (`cd web && npm run start`) on `http://localhost:3000`.
- Terminal font 15–16 pt, clean desktop, notifications muted.
- Pre-open tabs: `/pitch`, `/`, `/workspace`.
- Keep `docs/LIVE_PROOF.md` and `docs/LIVE_EBPF_PROOF.md` ready in editor/terminal.

## Shot List & Narration

1. **0:00 – 0:25 | Hook: Live Smoking Gun on Virtax 0.1.23 (Still Missing in 0.1.25)**
   - *Show:* `/` hero (`Stock 0.1.23` tab) and `docs/LIVE_PROOF.md` (`mch_2c79fc0c70916c4d0308` / `mch_8ab1ffca707431fb48c7`).
   - *Say:* "Boot a stock Virtax 0.1.23 microVM and run `ip addr`. `eth0` already runs MTU 1450 — and its IPv6 address stays stuck in `tentative` because `worker/ebpf/src/machine.rs` drops non-IPv4 packets. Even in `v0.1.25`, `programs.rs:811` still asserts `fn ipv6_is_dropped()`. That's Roadmap Item 01: IPv6 for machines."
2. **0:25 – 0:50 | Pitch Context & Addressing (`/pitch` → `/workspace`)**
   - *Show:* `/pitch` slides 1–3, then click `/workspace` → **Addressing**.
   - *Say:* "`vx-ipv6` adds dual-stack IPv6 with no L2 bridge. From one cluster seed, `vx-ipv6-core` deterministically derives the RFC 4193 `/48`, `/64` tenant prefix, EUI-64 `/128` ULA, `fe80::` link-local, and solicited-node multicast."
3. **0:50 – 1:30 | Tap Security & Geneve Failure Modes (`/workspace`)**
   - *Show:* **Packet Tracer**: (a) DAD NS from `::` → `REPLY NA`, (b) `PMTUD (Type 2)` → `PASS`, (c) same-network remote worker → `REDIRECT Geneve UDP/6082 (MTU 1450)`, (d) `fe80::1:22` → `DROP`, (e) `fe80::1:53` → `PASS`. Flash **Egress Rules** (`deny ::/0` catch-all + `MAX_RULES = 32`).
   - *Say:* "This matches Virtax's exact tap check order: DAD `::` is allowed only for NS/RS, ICMPv6 Type 2 Packet Too Big passes so Geneve MTU 1450 never black-holes connections, TCP MSS clamps to 1390, and allowlists warn if `deny ::/0` is missing."
4. **1:30 – 2:20 | Live 7 µs eBPF `RS → RA`, SLAAC, `ping6` & HTTP/IPv6 Proof**
   - *Show:* `/` → **With vx-ipv6** + **Live eBPF Proof** (`docs/LIVE_EBPF_PROOF.md`), then run `cargo test --workspace` (`14 passed`), `python tests/interop/verify_ndp_frames.py`, and `vx-ipv6 selftest`.
   - *Say:* "We patched upstream `worker/ebpf` and loaded `at_the_ipv6_machine` through the real Linux `6.18.0-boxd6` kernel BPF verifier — accepted on both `91f574d` and `v0.1.25`. Attaching it live at `TCX ingress Order::First` on real Virtax 0.1.23 microVM `mch_81ef5be79eeacf3f0dab` returned an 88-byte RA in 7 microseconds, autoconfigured global SLAAC IPv6, cleared `tentative`, hit 0% loss on `ping6`, and served HTTP/IPv6 200 OK."
5. **2:20 – 2:45 | Honest Scope & Reproducibility**
   - *Show:* `README.md` top + `LICENSING.md` + GitHub repo URL (`https://github.com/toufiqfarhan0/virtax-h`).
   - *Say:* "14 Rust tests, 7 TypeScript parity tests loading shared RFC vectors, Python wire verification, live 6.18.0-boxd6 verifier acceptance on `v0.1.25`, and live single-node RS-to-RA/ping6/HTTPv6 proof. Live proof attached via `aya` loader leaving stock `virtax-worker` untouched; patches follow upstream `REUSE.toml` licensing. Thanks for watching."

## Backup Plan If Anything Stalls Live
- Do not debug on camera for more than 10 seconds. Show `docs/LIVE_PROOF.md`, `docs/LIVE_EBPF_PROOF.md`, and the passing `scripts/verify-all.ps1` output, then continue.

## Judge Q&A Cheat Lines
- *"What is verified vs. not yet done?"* — Verified: 14/14 Rust, 7/7 TS parity, Python NA/RA decoder, 3/3 standalone `rustc` builds, live `0.1.23` `tentative` capture, `6.18.0-boxd6` BPF verifier acceptance on both `91f574d` and `v0.1.25`, and live `TCX ingress Order::First` proof (`7 µs RS → 88B RA`, SLAAC, `ping6 0% loss`, HTTP/IPv6 `200 OK`). Not swapped: stock `/usr/local/bin/virtax-worker` binary and multi-node Geneve `curl -6`.
- *"Why a companion TCX classifier?"* — `at_the_machine` already consumes `464` of the `512`-byte BPF stack on `6.18.0-boxd6`; adding inline IPv6 pushed it to `784` bytes, so splitting `at_the_ipv6_machine` matches upstream's own `at_the_connected_machine` pattern.
