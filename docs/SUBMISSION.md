# Virtax Holiday Hackathon Submission (`vx-ipv6`)

Form URL: `https://virtax.dev/hackathon/submit/` (deadline: **2 January 2027, 23:59 CET**).

## Field Drafts

- **Team name:** *(enter exact name you registered with — max 60 chars)*
- **Your email:** *(any registered team member email — max 120 chars)*
- **Code:** `https://github.com/toufiqfarhan0/virtax-h` *(make public before submitting)*
- **Video:** `https://youtu.be/...` *(upload ≤ 3:00 screen recording following `docs/DEMO.md`)*
- **Demo (optional):** *(leave empty or paste deployed URL)*
- **What you built (40–3,000 chars — copy-ready):**

> vx-ipv6 adds dual-stack IPv6 addressing, inline Neighbor Discovery (RFC 4861), SLAAC Router Advertisements (RFC 4862 / RDNSS, Geneve-safe MTU 1450), PMTUD / TCP MSS safety, and 128-bit eBPF egress filtering to Virtax — directly targeting Roadmap Item 01 ("IPv6 for machines").
>
> Live finding on stock Virtax 0.1.23 (boxd fra, kernel 6.18.0-boxd6, ABI 2): booting real busybox microVMs (mch_2c79fc0c70916c4d0308 and verify_live_virtax.sh rerun mch_8ab1ffca707431fb48c7) confirmed eth0 already uses MTU 1450 and stays stuck in "inet6 fe80::aff:fe40:2/64 scope link tentative" (docs/LIVE_PROOF.md) — matching upstream boxd-sh/virtax where worker/ebpf/src/machine.rs drops non-IPv4 packets and arp.rs/dhcp.rs/egress.rs/network.rs handle IPv4 only.
>
> Built during the hackathon:
> 1. Pure Rust core (vx-ipv6-core) + CLI (vx-ipv6): deterministic RFC 4193 /48 -> /64 -> /128 ULA & EUI-64 derivation, solicited-node multicast, checksum-verified 32B NA and 88B RA frames (A=1, L=0 no bridge, Option 5 MTU 1450, Option 25 RDNSS fe80::1), ICMPv6 Type 2 (PMTUD) pass-through, TCP MSS clamp helper (1390), and tap check-order parity with MOST_RULES=32 fail-closed 128-bit egress.
> 2. Live Linux 6.18.0-boxd6 Aya eBPF classifier (patches/worker/ebpf/src/ndp_aya.rs + patches/virtax-worker-ebpf-ipv6.patch against boxd-sh/virtax 91f574d): caught and fixed an unbounded checksum loop, the 512B BPF stack limit (split companion #[classifier] at_the_ipv6_machine), the 6-arg BPF register limit, and zeroed config.gateway MAC fallback. Both classifiers compiled cleanly in 1.31s and passed SchedClassifier::load().
> 3. Live end-to-end tap proof (mch_81ef5be79eeacf3f0dab on virtax-xe604e43, TCX ingress Order::First reusing /sys/fs/bpf/virtax-net maps): DBG [19,0,0,19,1,0,18,0] (19/19 tap hits, 0 drops), 7 us inline eBPF RS -> 88B RA, guest SLAAC autoconfigured fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 with default via fe80::1, tentative cleared, ping6 0% loss (0.210ms / 0.224ms avg), HTTP/IPv6 wget 200 OK ("vx-ipv6-live-ok"), host snmp6 InEchos 0->5, InRouterSolicits 0 (docs/LIVE_EBPF_PROOF.md).
> 4. Standalone Virtax integration modules (patches/worker/ebpf/src/{ndp,ipv6_egress}.rs, patches/control/network_v6.rs, additive protobufs, reference patches/virtax-worker-network-ipv6.patch), independent Python RFC 4861/4443 verifier, CI workflows, and a minimal warm-stone Next.js 15 app (/, /workspace, /pitch) sharing a byte-for-byte TS mirror of vx-ipv6-core.
>
> Verification: 14/14 Rust tests, 7/7 TS tests (loading tests/vectors/rfc_vectors.json), Python NA/RA decoder PASS, live 6.18.0-boxd6 BPF verifier + live Virtax 0.1.23 microVM RS/RA/SLAAC/ping6/HTTPv6 PASS. Scope note: live proof attached via aya loader leaving stock /usr/local/bin/virtax-worker untouched; multi-node Geneve curl -6 needs a 2-node cluster.
