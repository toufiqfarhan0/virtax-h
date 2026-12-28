# Virtax Holiday Hackathon Submission (`vx-ipv6`)

Form URL: `https://virtax.dev/hackathon/submit/` (deadline: **2 January 2027, 23:59 CET**).

## Field Drafts

- **Team name:** *(enter exact name you registered with — max 60 chars)*
- **Your email:** *(any registered team member email — max 120 chars)*
- **Code:** `https://github.com/toufiqfarhan0/virtax-h` *(public, standalone repo with patches — no full fork required)*
- **Video:** `https://youtu.be/...` *(upload ≤ 3:00 screen recording following `docs/DEMO.md`)*
- **Demo (optional):** *(leave empty or paste deployed URL)*
- **What you built (40–3,000 chars — copy-ready):**

> vx-ipv6 adds dual-stack IPv6 (Roadmap 01) plus an SRv6 active-active multi-path fabric + EVPN BGP Prefix-SID layer to Virtax, built directly on laurci's feedback ("check out srv6 / multi-path fabric / on top of the EVPN bgb announcer").
>
> Verified on Virtax 0.1.23 (boxd fra, kernel 6.18.0-boxd6, ABI 2) and upstream v0.1.25 (b04059eb6, cluster rules v13): stock 0.1.23 microVMs boot with eth0 MTU 1450 stuck in "fe80::aff:fe40:2/64 scope link tentative", and v0.1.25 worker/network/tests/programs.rs:811 still asserts fn ipv6_is_dropped().
>
> Built during the hackathon:
> 1. Hardened Aya TCX classifier at_the_ipv6_machine (patches/worker/ebpf/src/ndp_aya.rs, GPL-2.0-only, Order::First for 512B BPF stack). Zero warnings on v0.1.25, passes 6.18.0-boxd6 verifier. 28/28 Linux BPF_PROG_TEST_RUN (tests/bpf_test_run/): IPv4/ARP TCX_NEXT 78-79 ns, spoof/rogue/ext-hdr/gw:22/node/egress drops 97-322 ns, even/odd MSS 1440->1390 670-790 ns, NS->32B NA 2090 ns, RS->88B RA 2180 ns, all csums 0x0000. Live tap proof (mch_444c86b89f2b672d8636): 7 us RS->RA, 133,200 B HTTPv6 SHA-256, live drops, point-fork MAC/IPv4 re-key (docs/LIVE_HARDENED_PROOF.md).
> 2. Active-active 2-spine dual-stack SRv6 ECMP (tests/live/verify_srv6_multipath.sh, spine tag 0x01): native equal-weight nexthop encap seg6 verified 40/40 IPv6 End.DT6 (273/250 pkts) + 40/40 IPv4 End.DX4 (247/273 pkts), RT6 type=4 options [mss 1360] (matching Virtax's ingress default!), failover 0% loss (spine-a delta=0, spine-b +30 pkts, 133,210 B SHA-256 match on v4+v6), 0 leftover netns (docs/SRV6_FABRIC_PROOF.md).
> 3. Real v0.1.25 fabric/ EVPN BGP patch (patches/virtax-fabric-srv6.patch): RFC 9252 PREFIX_SID=40 (0xC0/0xD0, skips unknown TLVs, RFC 7606 withdraw) + wire::announce_srv6() (End.DT46=20 default) -> 202/202 virtax-fabric tests passing incl. loopback TCP UPDATE socket test.
> 4. Wired at_the_srv6_fabric eBPF classifier (srv6_fabric.rs, 1.68s bpfel, 0 warnings): 13/13 Linux BPF_PROG_TEST_RUN (41 ns bypass, 77 ns SRH accept, way0=31/way1=33 ECMP, last_entry=255 overflow guard, 20/20 failover).
> 5. 18/18 Rust tests, 7/7 TS parity, Python RFC verifier, REUSE.toml SPDX (LICENSING.md), Next.js 15 app.
>
> Scope: live tap proof left stock virtax-worker untouched; fabric patch verified via unit+loopback TCP tests (no external ToR switch); SRv6 lab used End.DT6+End.DX4 across netns (6.18.0-boxd6 lacks CONFIG_NET_VRF for End.DT46).
