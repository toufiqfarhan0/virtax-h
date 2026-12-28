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
4. **2:00 – 2:30 | Active-Active SRv6 ECMP, `202/202` `virtax-fabric` & `13/13` SRv6 BPF**
   - *Show:* `docs/SRV6_FABRIC_PROOF.md` (`273/250`, `247/273`, `202 passed`, `way0=31 way1=33`, `last_entry=255`).
   - *Say:* "After `laurci` asked about SRv6 multi-path fabric on top of the EVPN BGP announcer, we built all three layers: native active-active 2-spine ECMP across both IPv6 (`End.DT6`: 273 vs 250 packets) and IPv4-in-SRv6 (`End.DX4`: 247 vs 273 packets) with `0%` loss failover; a real RFC 9252 Attribute 40 patch in `boxd-sh/virtax` `v0.1.25` `fabric/` passing 202 of 202 tests including loopback TCP, unknown Sub-Sub-TLV skipping, non-L3-Service TLV pass-through, and malformed withdraw; and a wired `at_the_srv6_fabric` eBPF classifier passing 13 of 13 kernel `BPF_PROG_TEST_RUN` assertions with 31/33 flow distribution and `last_entry=255` overflow protection."
5. **2:30 – 2:45 | Interactive Workspace & Honest Scope**
   - *Show:* `/` (`SRv6 + EVPN BGP` tab) + `/workspace` + `LICENSING.md`.
   - *Say:* "18 Rust tests, 7 TS parity tests, 28 + 13 = 41 kernel `BPF_PROG_TEST_RUN` assertions, 202 `virtax-fabric` tests, active-active dual-stack SRv6 ECMP, and `REUSE.toml` SPDX licensing. Live tap left stock `virtax-worker` untouched; SRv6 lab used `End.DT6` + `End.DX4` because `6.18.0-boxd6` lacks `CONFIG_NET_VRF`. Thanks for watching."

## Judge Q&A Cheat Lines
- *"Why `1390` vs `1360`?"* — Internal Geneve MTU `1450` gives `1390` (`1450 - 40 - 20`). Both Virtax's public-port ingress (`docs.virtax.dev/internals/ingress.md`) and 2-SID SRv6 (`1500 - 40 - 8 - 32 = 1420`) converge on **`1360`**.
- *"Why `End.DT46` instead of `End.DT4` + `End.DT6`?"* — 1× SID and 1× RFC 9252 Route Type 5 announcement per tenant VNI instead of 2×. Because `CONFIG_NET_VRF` is absent in `6.18.0-boxd6`, our live dual-stack lab ran **`End.DT6 table 254` + `End.DX4 nh4`** while `End.DT46 = 20` is verified in the RFC 9252 Attribute 40 BGP codec (`202/202` `virtax-fabric` tests).
- *"Did you leave any cluster resources behind?"* — No: `0 machines, 0 points, 0 networks, 0 disks`, `0` leftover `vx-sr-*` netns.
