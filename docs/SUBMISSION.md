# Virtax Holiday Hackathon Submission (`vx-ipv6`)

Form URL: `https://virtax.dev/hackathon/submit/` (deadline: **2 January 2027, 23:59 CET**, winners **8 January 2027**).

## Field Drafts

- **Team name:** `Team Dot`
- **Your email:** *(registered team email)*
- **Code:** `https://github.com/toufiqfarhan0/virtax-h`
- **Live walkthrough video (YouTube, ≤ 3:00):** `https://youtu.be/RTIIO9gGBQg`
- **Launch video (X):** `https://x.com/velnoxvwwd/status/2138657387091488881`
- **Demo (optional):** *(leave empty)*
- **What you built (40–3,000 chars — plain, human, copy-ready):**

> Stock Virtax microVMs boot with IPv6 stuck in tentative, and v0.1.26 (worker/network/tests/programs.rs:812) still asserts ipv6_is_dropped(). vx-ipv6 adds native IPv6 to Virtax microVMs (Roadmap Item 01) without adding an L2 bridge, plus SRv6 multi-path forwarding and RFC 9252 EVPN BGP Prefix-SID support in fabric/.
>
> How it works under the hood:
> - Separate TCX ingress eBPF program (at_the_ipv6_machine, Order::First) because at_the_machine already uses 464/512 stack bytes. Non-IPv6 packets return TCX_NEXT in 72 ns.
> - Inline SLAAC and Neighbor Discovery inside eBPF (32 B NA, 88 B RA, A=1, L=0, MTU 1450, RDNSS fe80::1, checksums folding to 0x0000).
> - Geneve-safe TCP MSS clamping to 1390 (even and odd options), ICMPv6 Type 2 PTB pass-through, anti-spoofing (:: allowed strictly for DAD/RS/MLDv2), gateway DNS-only guard, and fail-closed 128-bit egress rules (MOST_RULES = 32).
> - Separate taps-v6/ pin directory so worker restarts never collide with IPv4 recovery, plus scripts/install-worker-ipv6.sh (dot-stock backup and auto-rollback) and scripts/vx-ipv6-ctl.py (direct Linux bpf(2) CLI, no bpftool dependency).
>
> Verified live on Linux 6.18.0-boxd6 (boxd fra):
> - Patched v0.1.26 virtax-control (ctl-0, 36 MB) and virtax-worker (worker-0, 67 MB) running live; cluster rules safely held at 12 because ingress-0 stays on stock 0.1.23.
> - 7-step native vx CLI E2E passed: vx machine create boots into dynamic global /64 + default route via fe80::1, restart keeps taps-v6/ and IPv6, point-fork re-keys MAC (02->03), and 3 churn VMs leave PIN_COUNT=2 with zero leaks.
> - 41/41 kernel BPF_PROG_TEST_RUN checks pass: 28/28 IPv6 (72 ns bypass, 87-284 ns drops, 1.76 us RS->RA, 1.99 us NS->NA) and 13/13 SRv6 (PerCpuArray, way0=31/way1=33, last_entry=255 guard, failover delta 0/20).
> - Cross-VM Geneve IPv6 across two Frankfurt VMs on real UDP/6082 (MTU 1450): ping6 4/4 (0% loss), 1402 B pass / 1403 B fail, 133,210 B curl -6 SHA-256 match, and inner IPv6 TCP SYN/SYN-ACK pcap showing options [mss 1390].
> - fabric/ patch (27.5 KB) forwards prefix_sid into wire::Reach (208 tests passing) and peers live with FRRouting bgpd 8.4.4 over [::1]:1790 (EVPN Type 5 attrlen 128 installed best #1 and withdrawn cleanly). 6-netns SRv6 ECMP lab runs 40/40 IPv6 (End.DT6) + 40/40 IPv4 (End.DX4) with 0% loss failover.
> - 18 Rust tests, 7 TS parity tests, Python RFC verifier, REUSE.toml-aligned SPDX licensing, and a companion web UI (/proofs has copy-paste live commands).
>
> External limits: boxd's 6.18.0-boxd6 kernel omits CONFIG_NET_VRF (so live lab ran End.DT6 + End.DX4 while End.DT46 ships in BGP), FRR 8.4.4 CLI hides optional Attr 40, and cloud VMs have no physical ToR switches.
