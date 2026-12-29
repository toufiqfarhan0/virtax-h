# Virtax Holiday Hackathon Submission (`vx-ipv6`)

Form URL: `https://virtax.dev/hackathon/submit/` (deadline: **2 January 2027, 23:59 CET**, winners **8 January 2027**).

## Field Drafts

- **Team name:** *(enter exact name you registered with — max 60 chars)*
- **Your email:** *(any registered team member email — max 120 chars)*
- **Code:** `https://github.com/toufiqfarhan0/virtax-h` *(public, standalone repo with rebased `v0.1.26` patches)*
- **Video:** `https://youtu.be/...` *(upload ≤ 3:00 screen recording following `docs/DEMO.md`)*
- **Demo (optional):** *(leave empty or paste deployed URL)*
- **What you built (40–3,000 chars — copy-ready):**

> vx-ipv6 ships native dual-stack IPv6 (Roadmap 01) plus an SRv6 multi-path fabric + RFC 9252 EVPN BGP Prefix-SID layer for Virtax, built directly on laurci's SRv6/EVPN feedback and melchior0048's prod-readiness review.
>
> Upstream boxd-sh/virtax v0.1.26 (e16fa1628) still asserts fn ipv6_is_dropped() at worker/network/tests/programs.rs:812; stock 0.1.23 microVMs boot with eth0 MTU 1450 stuck in fe80::aff:fe40:2/64 scope link tentative.
>
> Built during the hackathon & verified on v0.1.26 (Linux 6.18.0-boxd6):
> 1. Real swapped v0.1.26 virtax-worker (67 MB, WORKER_BUILD_RC=0) & virtax-control ctl-0 (36 MB, CTL_UPGRADE_RC=0, both reporting BUILD 8879778c328afbbf / RULES 5-14; ingress-0 remains 0.1.23 so Virtax holds cluster rules at 12). Worker attaches at_the_ipv6_machine at TCX Order::First with separate taps-v6/ restart-safe pins and 6 pinned maps (incl. PerCpuArray VX_SRV6_STATS). Managed by scripts/install-worker-ipv6.sh (auto-rollback) & scripts/vx-ipv6-ctl.py (direct Linux bpf(2), zero bpftool dep, incl. clear-node).
> 2. Hardened 7-step native vx CLI E2E (E2E_RC=0, zero custom aya loader, zero arp on): vx machine create boots fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 dynamic + default via fe80::1, systemctl restart preserves taps-v6/ & IPv6, point-fork re-keys MAC 02->03, 3-VM churn leaves PIN_COUNT=2 and 0 leaks (docs/PROD_WORKER_PROOF.md).
> 3. 41/41 v0.1.26 kernel BPF_PROG_TEST_RUN: 28/28 at_the_ipv6_machine (72 ns bypass, 87-284 ns drops, 1760 ns RS->88B RA, 1990 ns NS->32B NA, odd/even MSS 1440->1390, csum 0x0000) + 13/13 at_the_srv6_fabric (PerCpuArray, 49 ns bypass, 104 ns SRH, way0=31/way1=33, 75 ns last_entry=255 guard, way0_delta=0 way1_delta=20 failover).
> 4. v0.1.26 fabric/ EVPN BGP patch (27,541 B): forwards prefix_sid into wire::Reach (208 passed; 0 failed; 4 ignored + 2-speaker TCP FSM asserting Reach.prefix_sid == Some(sid)). Peered live against real external FRR bgpd 8.4.4 over [::1]:1790 (FRR3_DONE=0, EVPN T5 attrlen 128 valid/best #1, clean withdraw & Cease).
> 5. Cross-VM Geneve IPv6 on real UDP/6082 (MTU 1450): ping6 0% loss (9.181 ms), 1402B ok / 1403B fail, 133,210 B curl -6 SHA-256 match, outer UDP/6082 pcap + inner IPv6 TCP SYN/SYN-ACK options [mss 1390]. Active-active 2-spine SRv6 lab: 40/40 v6 End.DT6 + 40/40 v4 End.DX4, 0% loss failover (docs/SRV6_FABRIC_PROOF.md).
> 6. 18/18 Rust tests, 7/7 TS parity, Python RFC verifier, REUSE.toml SPDX (LICENSING.md), optional Next.js companion UI (/, /architecture, /proofs, /workspace, /pitch).
>
> Scope: ingress-0 stayed on 0.1.23 (holding rules at 12); modprobe vrf confirmed 6.18.0-boxd6 lacks CONFIG_NET_VRF for live End.DT46 (lab ran End.DT6+End.DX4); FRR 8.4.4 needed [::1] for RFC 8950 cap 5 and does not print Attr 40 in CLI; M2 showed NO-CARRIER right after point restore.
