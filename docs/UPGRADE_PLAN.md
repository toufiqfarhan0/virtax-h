# How to Push `vx-ipv6` From "Good Submission" to "$10k Contender"

Honest gap analysis against the actual top Dec 2026 Virtax entries (`hotfix`, `blackout`, `ramify`, `sluice`, `earlyriser`, `ferry`):

## Tier 1 — Completed Before 2 Jan
1. **Live Virtax 0.1.23 cluster receipts (DONE on `virtax-ipv6` boxd VM)**
   - Captured real `vx node list`, `vx network create`, `vx machine create`, and live `ip addr` inside real busybox microVMs (`mch_2c79fc0c70916c4d0308` and `verify_live_virtax.sh` rerun `mch_8ab1ffca707431fb48c7`).
   - Verbatim outputs stored in `docs/LIVE_PROOF.md` (zero simulated output disguised as live).
2. **Close real IPv6-over-Geneve failure modes (DONE)**
   - ICMPv6 Type 2 (`Packet Too Big`) PMTUD pass-through (`packet.rs`, `ndp.rs`, `ndp_aya.rs`).
   - TCP MSS clamping helper (`1390 = 1450 - 40 - 20`) (`ndp.rs`).
   - Post-fork unique MAC / EUI-64 DAD collision guidance (`PAIN_POINTS.md`).
3. **Live Linux kernel BPF verifier check (DONE on `6.18.0-boxd6`)**
   - Caught & fixed unbounded checksum carry loop and 512-byte stack overflow; both `at_the_machine` and `at_the_ipv6_machine` accepted (`docs/LIVE_EBPF_PROOF.md`).

## Tier 2 — Remaining Before 2 Jan (Highest Judge Impact)
4. **DONE — `ndp_aya.rs` DAD self-target guard + inline `RS → 88B RA` + live TCX tap proof on `virtax-ipv6`**
   - Fixed 6-arg BPF call limit + zeroed `config.gateway` MAC (`gateway_mac` fallback to `02:00:0a:40:00:01`).
   - Attached `at_the_ipv6_machine` live at `TCX ingress Order::First` on real Virtax `0.1.23` microVM `mch_81ef5be79eeacf3f0dab` (`virtax-xe604e43`): **7 µs inline `RS → 88B RA`**, SLAAC `fd1f:b15d:3ec4:4000:0:aff:fe40:2/64`, `tentative` cleared, `ping6` **0% loss**, HTTP/IPv6 **`200 OK` (`vx-ipv6-live-ok`)**, `DBG [19,0,0,19,1,0,18,0]`.
   - Saved reference `patches/virtax-worker-network-ipv6.patch` for native `virtax-worker` integration (multi-node Geneve `curl -6` requires a 2-node cluster).
5. **Dual-stack DNS `AAAA` synthetic responder**
   - Wire `AaaaRecord` (already defined in `patches/proto/ipv6_extension.proto`) into the worker resolver so internal hostnames resolve both `A` and `AAAA`.
6. **Public GitHub push + 2:45 crisp screen recording**
   - Record real terminal + live `vx` + `/workspace` + `/pitch` strictly under 3:00 (`docs/DEMO.md`).
   - Submit via `https://virtax.dev/hackathon/submit/` before `2027-01-02 23:59 CET`.
