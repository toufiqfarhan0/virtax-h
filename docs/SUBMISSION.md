# Virtax Holiday Hackathon Submission (`vx-ipv6`)

Form URL: `https://virtax.dev/hackathon/submit/` (deadline: **2 January 2027, 23:59 CET**).

## Field Drafts

- **Team name:** *(enter exact name you registered with — max 60 chars)*
- **Your email:** *(any registered team member email — max 120 chars)*
- **Code:** `https://github.com/toufiqfarhan0/virtax-h` *(public, standalone repo with patches — no full fork required)*
- **Video:** `https://youtu.be/...` *(upload ≤ 3:00 screen recording following `docs/DEMO.md`)*
- **Demo (optional):** *(leave empty or paste deployed URL)*
- **What you built (40–3,000 chars — copy-ready):**

> vx-ipv6 adds dual-stack IPv6 (Roadmap 01) plus an SRv6 multi-path fabric + EVPN BGP Prefix-SID layer to Virtax, built directly on laurci's feedback ("check out srv6 / multi-path fabric / on top of the EVPN bgb announcer").
>
> Verified on Virtax 0.1.23 (boxd fra, kernel 6.18.0-boxd6, ABI 2) and upstream v0.1.25 (b04059eb6, cluster rules v13): stock 0.1.23 microVMs boot with eth0 MTU 1450 stuck in "fe80::aff:fe40:2/64 scope link tentative", and v0.1.25 worker/network/tests/programs.rs:811 still asserts fn ipv6_is_dropped().
>
> Built during the hackathon:
> 1. Hardened Aya TCX classifier (patches/worker/ebpf/src/ndp_aya.rs, GPL-2.0-only) split out as at_the_ipv6_machine (Order::First) for the 512B BPF stack. Compiles with zero warnings on v0.1.25 (12.81s cold / 1.66s incremental) and passes the live 6.18.0-boxd6 verifier: config.mask-aware tenant prefixes, MAC+IPv6 anti-spoof, RFC 4861 Hop Limit 255, rogue-RA/Redirect/R=1-NA drop, HBH Router Alert MLDv2 pass (Hop Limit 1), Fragment/ext-hdr drop, inline RS->88B RA & NS->32B NA, PMTUD Type 2, gateway :53 + Echo, VX_NODES6, even/odd-offset TCP SYN MSS 1390 clamp, and fail-closed VX_EGRESS6 (MOST_RULES=32).
> 2. 28/28 real Linux kernel BPF_PROG_TEST_RUN assertions (tests/bpf_test_run/) on isolated maps: IPv4/ARP TCX_NEXT 78-79 ns/pkt, drops 97-322 ns, MSS 1440->1390 670-790 ns, NS->NA 2090 ns, RS->RA 2180 ns — all NA/RA/TCP checksums 0x0000 (docs/BPF_TEST_RUN_PROOF.md).
> 3. Live hardened tap proof (mch_444c86b89f2b672d8636): 7 us RS->88B RA, SLAAC IPv6, 133,200 B bulk HTTP/IPv6 exact SHA-256 (MSS 1390), live drops on fe80::1:22, ::1:8095, and fd00:99::1:443. Live point-fork check proved Virtax re-keys MAC/IPv4 (02:00:0a:40:00:02 -> 03), keeping EUI-64 collision-free (docs/LIVE_HARDENED_PROOF.md).
> 4. SRv6 Multi-Path Fabric & EVPN BGP (crates/vx-srv6-fabric/, patches/worker/ebpf/src/srv6_fabric.rs): RFC 8986 SIDs recommending End.DT46 (1x SID & 1x Route Type 5/VNI), RFC 8754 SRH (2-SID = 1420 B MTU / 1360 B MSS — matching Virtax's ingress default!), RFC 9252 BGP Attr Type 40 (0xC0), MOST_WAYS=8 ECMP. Live 2-spine Linux lab (tests/live/verify_srv6_multipath.sh): RT6 type=4 segleft 1->0, options [mss 1360], 133,210 B HTTP/IPv6 exact SHA-256 on primary & failover, spine-a frozen at 3498 B/21 pkts while spine-b jumped 686->3498 B (+2812 B/16 pkts), 0% loss, 0 leftover netns (docs/SRV6_FABRIC_PROOF.md).
> 5. 18/18 Rust tests, 7/7 TS parity, Python RFC verifier, v0.1.25 patches, REUSE.toml SPDX (LICENSING.md), Next.js 15 app.
>
> Scope: live tap capture used host arp on + static IPv6 endpoint, leaving stock virtax-worker untouched; SRv6 lab ran across Linux netns using End.DT6 table 254 (6.18.0-boxd6 lacks CONFIG_NET_VRF; End.DT46 installs cleanly).
