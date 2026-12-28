# Linux Kernel `BPF_PROG_TEST_RUN` Proof (`v0.1.25`, `6.18.0-boxd6`)

Captured verbatim on **28 December 2026** by running [`tests/bpf_test_run/src/main.rs`](../tests/bpf_test_run/src/main.rs) against the hardened `virtax-worker-ebpf` ELF compiled cleanly with **zero warnings** (`1.66s` incremental; initial cold `v0.1.25` build was `12.81s` — see [`docs/LIVE_EBPF_PROOF.md`](LIVE_EBPF_PROOF.md)) from **`boxd-sh/virtax` `v0.1.25` (`b04059eb6`)** with [`patches/worker/ebpf/src/ndp_aya.rs`](../patches/worker/ebpf/src/ndp_aya.rs).

All maps (`VIRTAX_CONFIG`, `VIRTAX_TAPS`, `VX_NODES6`, `VX_EGRESS_CFG`, `VX_EGRESS6`, `VX_REASONS`) ran **isolated in memory** using loopback `ifindex = 1` — zero modification to live cluster maps.

## Verbatim Output (28 / 28 Passed)

```text
   Compiling virtax-worker-ebpf v0.0.0 (/tmp/virtax-0125/worker/ebpf)
    Finished `release` profile [optimized + debuginfo] target(s) in 1.66s
   Compiling vx-bpf-test-run v0.1.0 (/tmp/vx-bpf-test-run)
    Finished `release` profile [optimized] target(s) in 0.85s
=== Linux BPF_PROG_TEST_RUN — at_the_ipv6_machine (28 cases, isolated maps) ===
CASE                                       VERDICT            OUT LEN   KERNEL TIME
PASS  1. ipv4-passthrough                  TCX_NEXT(-1)          60 B     79 ns/pkt  (repeat=1000)
PASS  2. arp-passthrough                   TCX_NEXT(-1)          60 B     78 ns/pkt  (repeat=1000)
PASS  3. spoofed-src-mac-drop              TC_ACT_SHOT(2)        78 B     97 ns/pkt  (repeat=1000)
PASS  4. spoofed-src-ipv6-drop             TC_ACT_SHOT(2)        78 B    217 ns/pkt  (repeat=1000)
PASS  5. unspec-src-on-tcp-drop            TC_ACT_SHOT(2)        78 B    241 ns/pkt  (repeat=1000)
PASS  6. unauthorized-multicast-drop       TC_ACT_SHOT(2)        66 B    244 ns/pkt  (repeat=1000)
PASS  7. dad-ns-unspec-pass                TC_ACT_OK(0)          78 B    305 ns/pkt  (repeat=1000)
PASS  8. gateway-ns-reply-na-32b           TC_ACT_REDIRECT(7)    86 B   2090 ns/pkt  (repeat=1)
PASS  9. router-solicit-reply-ra-88b       TC_ACT_REDIRECT(7)   142 B   2180 ns/pkt  (repeat=1)
PASS  10. pmtud-type2-pass                 TC_ACT_OK(0)          70 B    327 ns/pkt  (repeat=1000)
PASS  11. gateway-fe80-dns-53-pass         TC_ACT_OK(0)          66 B    257 ns/pkt  (repeat=1000)
PASS  12. gateway-fe80-ssh-22-drop         TC_ACT_SHOT(2)        78 B    256 ns/pkt  (repeat=1000)
PASS  13. tenant-gw-ssh-22-drop            TC_ACT_SHOT(2)        78 B    256 ns/pkt  (repeat=1000)
PASS  14. node-guard-fd00-99-drop          TC_ACT_SHOT(2)        78 B    277 ns/pkt  (repeat=1000)
PASS  15. egress-unset-fail-closed-drop    TC_ACT_SHOT(2)        78 B    322 ns/pkt  (repeat=1000)
PASS  16a. egress-none-external-drop       TC_ACT_SHOT(2)        78 B    246 ns/pkt  (repeat=1000)
PASS  16b. same-net-peer-mss-clamp-1390    TC_ACT_OK(0)          78 B    790 ns/pkt  (repeat=1)
PASS  17a. egress-allow-443-clamped        TC_ACT_OK(0)          78 B    740 ns/pkt  (repeat=1)
PASS  17b. egress-deny-80-catchall         TC_ACT_SHOT(2)        78 B    228 ns/pkt  (repeat=1000)
PASS  18. rogue-ra-to-ff02-1-drop          TC_ACT_SHOT(2)        70 B    206 ns/pkt  (repeat=1000)
PASS  19. dad-ns-to-unicast-node-drop      TC_ACT_SHOT(2)        78 B    218 ns/pkt  (repeat=1000)
PASS  20. ext-hdr-fragment-bypass-drop     TC_ACT_SHOT(2)        78 B    183 ns/pkt  (repeat=1000)
PASS  21. hbh-mldv2-ff02-16-pass           TC_ACT_OK(0)          90 B    201 ns/pkt  (repeat=1000)
PASS  22. tcp-syn-mss-after-nop-clamp      TC_ACT_OK(0)          82 B    710 ns/pkt  (repeat=1)
PASS  23. tcp-syn-odd-nop-mss-clamp        TC_ACT_OK(0)          82 B    670 ns/pkt  (repeat=1)
PASS  24. guest-ns-external-egress-drop    TC_ACT_SHOT(2)        78 B    281 ns/pkt  (repeat=1000)
PASS  25. rogue-redirect-137-drop          TC_ACT_SHOT(2)        78 B    203 ns/pkt  (repeat=1000)
PASS  26. rogue-na-router-flag-drop        TC_ACT_SHOT(2)        78 B    221 ns/pkt  (repeat=1000)
=== ALL 28 BPF_PROG_TEST_RUN ASSERTIONS PASSED (NA/RA/TCP csum=0x0000, MSS=1390) ===
```

## Exact Assertions Verified in Kernel Space
- **Zero-touch IPv4/ARP overhead:** `TCX_NEXT(-1)` in **`78–79 ns/pkt`**.
- **Anti-spoof, rogue ICMPv6 & extension headers:** MAC spoof (`97 ns`), IPv6 spoof (`217 ns`), `::` on TCP (`241 ns`), unauthorized multicast (`244 ns`), rogue RA to `ff02::1` (`206 ns`), rogue Redirect `137` (`203 ns`), rogue `R=1` NA `136` (`221 ns`), `::` DAD NS to unicast node (`218 ns`), guest NS to external IPv6 under `EGRESS_NONE` (`281 ns`), and IPv6 Fragment extension header (`183 ns`) all return `TC_ACT_SHOT(2)`.
- **Wire-level frame & checksum accuracy:**
  - `NA` (`86 B`): `dst_mac == guest`, `src_mac == 02:00:0a:40:00:01`, `hop_limit == 255`, `type == 136`, `R=1,S=1,O=1`, `target == fe80::1`, ICMPv6 checksum == **`0x0000`**.
  - `RA` (`142 B`): `src_mac == 02:00:0a:40:00:01`, `hop_limit == 255`, `type == 134`, `A=1, L=0` (routed tap, no bridge), Prefix == `fd1f:b15d:3ec4:4000::/64`, Option 5 `MTU == 1450`, Option 25 `RDNSS == fe80::1`, ICMPv6 checksum == **`0x0000`**.
- **RFC 3810 MLDv2 with Hop-by-Hop Router Alert (`next_hdr = 0`, `[5,2,0,0]`, `hop_limit = 1`, `code = 0`):** explicitly allowed to `ff02::16` (`201 ns`).
- **Inline bounded-TLV TCP SYN MSS clamp (even & odd offsets):** `1440 → 1390` verified at offset 20 (`16b`, `17a`), after two `NOP` bytes (`22`), and at an **odd-aligned offset after one `NOP` byte (`23`)**, with `R_MSS_CLAMPED` incremented and TCP checksum == **`0x0000`**.
- **Fail-closed egress & node guard:** `EGRESS_UNSET` drops (`322 ns`), `EGRESS_NONE` drops external (`246 ns`) while allowing same-tenant `/64`, `VX_NODES6` drops `fd00:99::1:443` (`277 ns`), `Rules` mode allows `2606:4700:4700::/48 TCP 443` and drops `:80` via trailing `deny ::/0` (`228 ns`).
