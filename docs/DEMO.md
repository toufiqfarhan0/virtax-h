# 3-Minute Demo Video Script (`vx-ipv6`)

Target length: **2:45** (strictly under the 3:00 cap — terminal-first infrastructure proof!).

## Pre-Recording Checklist
- Terminal font 15–16 pt, clean desktop, notifications muted.
- Pre-open markdown/log views: `docs/PROD_WORKER_PROOF.md`, `docs/SRV6_FABRIC_PROOF.md`, `docs/BPF_TEST_RUN_PROOF.md`, and optional web companion (`http://localhost:3000/`).

## Shot List & Narration

1. **0:00 – 0:25 | Hook: Stock Gap (`0.1.23` & `v0.1.26`)**
   - *Show:* `docs/LIVE_PROOF.md` (`tentative` on `eth0`) + `worker/network/tests/programs.rs:812` (`fn ipv6_is_dropped()`).
   - *Say:* "Boot a stock Virtax microVM and `eth0` already uses MTU 1450 — with IPv6 stuck in `tentative` forever. Even in `v0.1.26`, `programs.rs:812` still asserts `fn ipv6_is_dropped()`. That's Roadmap Item 01: IPv6 for machines."
2. **0:25 – 1:15 | Real Swapped `virtax-worker` + `virtax-control` `v0.1.26` (Zero Custom Loader)**
   - *Show:* `docs/PROD_WORKER_PROOF.md` §1–2 (`WORKER_BUILD_RC=0`, `CTL_UPGRADE_RC=0`, `ctl-0` `5-14` + `worker-0` `5-14`, cluster held at `12`, `vx machine create`, `fd1f:b15d:3ec4:4000:0:aff:fe40:2/64`, `vx-ipv6-ctl.py status`, `systemctl restart virtax-worker`, point-fork `02 → 03`, 3-VM churn, `PIN_COUNT=2`).
   - *Say:* "We built the full patched `v0.1.26` `virtax-worker` release binary (`67 MB`), installed it with automatic rollback and a separate `taps-v6/` pin directory, and wrote a zero-`bpftool` operator CLI using direct Linux `bpf(2)` syscalls. With zero custom loader and zero `arp on`, stock `vx machine create` boots straight into global SLAAC IPv6 with a default route via `fe80::1`. Restarting `virtax-worker` preserves the pin and address, point-fork re-keys MAC and IPv4 automatically, and three churn VMs leave zero leaked pins."
3. **1:15 – 1:55 | 41/41 `v0.1.26` Kernel `BPF_PROG_TEST_RUN` + Cross-VM Geneve UDP/`6082`**
   - *Show:* `docs/PROD_WORKER_PROOF.md` §3 & §5 (`28/28` + `13/13` `PerCpuArray`, Geneve `1402B` pass / `1403B` fail, `133,210 B` SHA-256, `udp/6082` pcap + inner IPv6 `options [mss 1390]`).
   - *Say:* "All 41 kernel `BPF_PROG_TEST_RUN` assertions pass on the `v0.1.26` ELF: IPv4/ARP bypass in 72 ns, security drops in 87–284 ns, inline `RS → 88B RA` in 1.76 µs, `NS → 32B NA` in 1.99 µs, and `at_the_srv6_fabric` with `PerCpuArray` counters splits 64 flows 31/33 across both spines with `last_entry=255` overflow protection and `way0_delta=0 way1_delta=20` failover. Across two separate `fra` VMs directly on Virtax's UDP/`6082` Geneve port (`MTU 1450`), `ping6` hits 0% loss, `1402 B` passes while `1403 B` fails locally, a 133,210-byte `curl -6` matches SHA-256 byte-for-byte, and `tcpdump` confirms inner IPv6 `options [mss 1390]`."
4. **1:55 – 2:30 | `wire::Reach.prefix_sid`, External FRR `8.4.4` `bgpd` & Active-Active SRv6 Lab**
   - *Show:* `docs/PROD_WORKER_PROOF.md` §4 (`208 passed`, `FRR3_DONE=0`, `valid, external, best #1`, `attrlen 128`) + `docs/SRV6_FABRIC_PROOF.md` (`40/40` v6 + `40/40` v4, failover `0%` loss).
   - *Say:* "For `laurci`'s SRv6 + EVPN BGP feedback, our `v0.1.26` `fabric/` patch forwards `prefix_sid` into `wire::Reach`, passes 208 unit tests, asserts `r.prefix_sid == Some(sid)` across two TCP speakers, and peers live with real external FRRouting `bgpd 8.4.4` over `[::1]:1790` — installing our EVPN Type 5 `End.DT46` route as `best #1` and withdrawing cleanly. Our 6-netns active-active 2-spine lab proves 40/40 IPv6 (`End.DT6`) and 40/40 IPv4 (`End.DX4`) flows with 0% loss failover."
5. **2:30 – 2:45 | Honest Scope & Companion Web App**
   - *Show:* `/` + `/architecture` + `/proofs` + `LICENSING.md`.
   - *Say:* "`REUSE.toml`-aligned SPDX licensing, 18 Rust tests, 7 TS parity tests, Python wire verifier, and a 5-page companion web UI. Honest limits: `ctl-0` and `worker-0` run `v0.1.26` while `ingress-0` stays on `0.1.23`, `modprobe vrf` confirmed `6.18.0-boxd6` lacks `CONFIG_NET_VRF` for live `End.DT46`, and FRR `8.4.4` accepted `attrlen 128` without printing Attr `40` in CLI. Thanks for watching."

## Judge Q&A Cheat Lines
- *"Why `taps-v6/` separate from `taps/`?"* — `take_the_taps()` iterates `taps/` on worker restart; separate pins prevent IPv6 links from colliding with `at_the_machine` recovery.
- *"Why direct `bpf(2)` in `vx-ipv6-ctl.py`?"* — Custom kernels like `6.18.0-boxd6` lack a matching `linux-tools` `bpftool` package.
- *"Why `End.DT46` in BGP but `End.DT6` + `End.DX4` live?"* — `End.DT46` halves SID/BGP state; `6.18.0-boxd6` lacks `CONFIG_NET_VRF` (`vrftable`), whereas `End.DT6 table 254` + `End.DX4 nh4` run natively with zero kernel rebuild.
- *"Did you leave any temporary VMs or resources behind?"* — No: `virtax-ipv6-w2` destroyed, `0 machines, 0 points, 0 networks, 0 disks`, `taps-v6/` empty.
