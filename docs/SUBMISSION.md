# Virtax Holiday Hackathon Submission (`vx-ipv6`)

Form URL: `https://virtax.dev/hackathon/submit/` (deadline: **2 January 2027, 23:59 CET**).

## Field Drafts

- **Team name:** *(enter exact name you registered with — max 60 chars)*
- **Your email:** *(any registered team member email — max 120 chars)*
- **Code:** `https://github.com/toufiqfarhan0/virtax-h` *(public, standalone repo with patches — no full fork required)*
- **Video:** `https://youtu.be/...` *(upload ≤ 3:00 screen recording following `docs/DEMO.md`)*
- **Demo (optional):** *(leave empty or paste deployed URL)*
- **What you built (40–3,000 chars — copy-ready):**

> vx-ipv6 adds dual-stack IPv6 addressing, inline Neighbor Discovery (RFC 4861), SLAAC Router Advertisements (RFC 4862 / RDNSS, Geneve-safe MTU 1450), PMTUD / TCP MSS safety, and 128-bit eBPF egress filtering to Virtax — directly targeting Roadmap Item 01 ("IPv6 for machines").
>
> Verified against stock Virtax 0.1.23 AND upstream v0.1.25 (b04059eb6, rules 13): booting real busybox microVMs on 0.1.23 (boxd fra, kernel 6.18.0-boxd6, ABI 2; mch_2c79fc0c70916c4d0308 and rerun mch_8ab1ffca707431fb48c7) confirmed eth0 uses MTU 1450 and stays stuck in "inet6 fe80::aff:fe40:2/64 scope link tentative". On v0.1.25, worker/network/tests/programs.rs:811 still asserts fn ipv6_is_dropped().
>
> Built during the hackathon:
> 1. Pure Rust core (vx-ipv6-core) + CLI (vx-ipv6): deterministic RFC 4193 /48 -> /64 -> /128 ULA & EUI-64 derivation, solicited-node multicast, checksum-verified 32B NA and 88B RA frames (A=1, L=0 no bridge, Option 5 MTU 1450, Option 25 RDNSS fe80::1), ICMPv6 Type 2 (PMTUD) pass-through, TCP MSS clamp helper (1390), and MOST_RULES=32 fail-closed 128-bit egress.
> 2. Live Linux 6.18.0-boxd6 Aya eBPF classifier (patches/worker/ebpf/src/ndp_aya.rs + patches/virtax-worker-ebpf-ipv6.patch): caught and fixed an unbounded checksum loop, 512B BPF stack limit (companion #[classifier] at_the_ipv6_machine), 6-arg BPF register limit, and zeroed config.gateway MAC fallback. Passed SchedClassifier::load() on BOTH 91f574d (0.1.23) and v0.1.25 (b04059eb6); worker/network patch rebased cleanly to v0.1.25 line 1082.
> 3. Live end-to-end tap proof (mch_81ef5be79eeacf3f0dab on virtax-xe604e43, TCX ingress Order::First reusing /sys/fs/bpf/virtax-net pinned maps): DBG [19,0,0,19,1,0,18,0] (19/19 tap hits, 0 drops), 7 us inline eBPF RS -> 88B RA, SLAAC fd1f:b15d:3ec4:4000:0:aff:fe40:2/64, tentative cleared, ping6 0% loss (0.210ms / 0.224ms avg), HTTP/IPv6 wget 200 OK ("vx-ipv6-live-ok"), host snmp6 InEchos 0->5, InRouterSolicits 0 (docs/LIVE_EBPF_PROOF.md).
> 4. Standalone patches & SPDX hygiene (LICENSING.md matching upstream REUSE.toml: Apache-2.0 standalone, GPL-2.0-only eBPF patches, PolyForm Core diff context), Python RFC 4861/4443 verifier, CI workflows, and a minimal warm-stone Next.js 15 app (/, /workspace, /pitch) mirroring vx-ipv6-core.
>
> Verification: 14/14 Rust, 7/7 TS (loading tests/vectors/rfc_vectors.json), Python NA/RA decoder PASS, v0.1.25 BPF verifier ACCEPT, live 0.1.23 microVM RS/RA/SLAAC/ping6/HTTPv6 PASS. Scope: live proof attached via aya loader leaving stock /usr/local/bin/virtax-worker untouched; multi-node Geneve curl -6 needs a 2-node cluster.
