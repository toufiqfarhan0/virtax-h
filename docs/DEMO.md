# 3-Minute Demo Video Script (`vx-ipv6`)

Target length: **2:45** (strictly under the 3:00 cap — judges explicitly do **not** run submitted code for security reasons, so this video is your primary proof).

## Pre-Recording Checklist
- Production UI running (`cd web && npm run start`) on `http://localhost:3000`.
- Terminal font 15–16 pt, clean desktop, notifications muted.
- Pre-open tabs: `/`, `/workspace`, `docs/BPF_TEST_RUN_PROOF.md`, `docs/LIVE_HARDENED_PROOF.md`, `docs/SRV6_FABRIC_PROOF.md`.

## Shot List & Narration

1. **0:00 – 0:25 | Hook: Live Smoking Gun (`0.1.23` & `v0.1.25`)**
   - *Show:* `/` hero (`Stock 0.1.23` tab) + `docs/LIVE_PROOF.md`.
   - *Say:* "Boot a stock Virtax 0.1.23 microVM and `eth0` already runs MTU 1450 — with IPv6 stuck in `tentative` forever because `machine.rs` drops non-IPv4 packets. Even in `v0.1.25`, `programs.rs:811` still asserts `fn ipv6_is_dropped()`. That's Roadmap Item 01: IPv6 for machines."
2. **0:25 – 1:10 | 28/28 Real Linux `BPF_PROG_TEST_RUN` Kernel Security Matrix**
   - *Show:* `docs/BPF_TEST_RUN_PROOF.md` (scroll through all 28 cases + ns/pkt column).
   - *Say:* "We built a hardened Aya TCX ingress classifier (`at_the_ipv6_machine`, split out for the 512-byte BPF stack), compiled cleanly with zero warnings against `v0.1.25`, and ran 28 adversarial assertions straight through the Linux `6.18.0-boxd6` kernel BPF interpreter. IPv4 and ARP pass through untouched in 78 to 79 nanoseconds. Spoofed MAC, spoofed source IPv6, rogue RA, Redirect, router-flagged NA, fragment extension headers, gateway `:22`, node-guard, and fail-closed egress all drop in 97 to 322 nanoseconds. Inline `RS → 88B RA`, `NS → 32B NA`, and even/odd-offset TCP SYN MSS `1440 → 1390` clamping all verify to checksum `0x0000`."
3. **1:10 – 2:00 | Live MicroVM: 7 µs `RS → RA`, 133 KB Bulk SHA-256, Blocks & Point-Fork**
   - *Show:* `docs/LIVE_HARDENED_PROOF.md` (`mch_444c86b89f2b672d8636`, `VX_REASONS`, `tcpdump`, `M1` vs `M2` fork).
   - *Say:* "Attached live on a real Virtax microVM tap: `RS → 88B RA` completes in 7 microseconds, SLAAC configures global IPv6, a 133,200-byte bulk HTTP/IPv6 transfer matches SHA-256 byte-for-byte with `options [mss 1390]`, and `fe80::1:22`, `::1:8095`, and node-guard `fd00:99::1:443` are all dropped directly in the kernel. Our live point-fork check proved Virtax re-keys MAC and IPv4 automatically (`02:00:0a:40:00:02 → 03`), making EUI-64 IPv6 collision-free — with zero leftover resources."
4. **2:00 – 2:30 | SRv6 Multi-Path Fabric & Live 2-Spine Failover (`laurci`'s Feedback)**
   - *Show:* `docs/SRV6_FABRIC_PROOF.md` (`RT6 type=4 segleft=1 -> 0`, `mss 1360`, `3498 / 21` failover) + `crates/vx-srv6-fabric/`.
   - *Say:* "After `laurci` suggested SRv6 multi-path fabric on top of the EVPN BGP announcer, we built `vx-srv6-fabric` — RFC 8986 SIDs recommending `End.DT46`, RFC 8754 SRH, RFC 9252 BGP Attribute Type 40, and `MOST_WAYS = 8` ECMP — and ran a live 2-spine Linux lab. A 2-SID SRH gives MTU 1420 and MSS 1360 — matching Virtax's exact ingress default. Tearing down `spine-a` failed over cleanly to `spine-b` with 0% loss and an exact 133,210-byte SHA-256 match."
5. **2:30 – 2:45 | Interactive Workspace & Honest Scope**
   - *Show:* `/workspace` (`PMTUD Type 2`, `deny ::/0`, `0x0000` hex) + `README.md` + `LICENSING.md`.
   - *Say:* "18 Rust tests, 7 TS parity tests, Python wire verifier, 28/28 `BPF_PROG_TEST_RUN` on `v0.1.25`, live 133 KB bulk HTTPv6 + block proofs, live 2-spine SRv6 failover, and clean `REUSE.toml` SPDX licensing. Live capture attached via `aya` leaving stock `virtax-worker` untouched; SRv6 lab ran across Linux netns (`End.DT6 table 254` since `6.18.0-boxd6` lacks `CONFIG_NET_VRF`). Thanks for watching."

## Judge Q&A Cheat Lines
- *"Why `1390` vs `1360`?"* — Internal Geneve MTU `1450` gives `1390` (`1450 - 40 - 20`). Both Virtax's public-port ingress (`docs.virtax.dev/internals/ingress.md`) and 2-SID SRv6 (`1500 - 40 - 8 - 32 = 1420`) converge on **`1360`**.
- *"Why `End.DT46` instead of `End.DT4` + `End.DT6`?"* — 1× SID and 1× RFC 9252 Route Type 5 announcement per tenant VNI instead of 2×. Note `CONFIG_NET_VRF` is absent in `6.18.0-boxd6`, so our live lab ran `End.DT6 table 254` while verifying `End.DT46` installs cleanly.
- *"Did you leave any cluster resources behind?"* — No: `0 machines, 0 points, 0 networks, 0 disks`, `0` leftover `vx-sr-*` netns.
