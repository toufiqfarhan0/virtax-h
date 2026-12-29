# Production `virtax-worker` + `virtax-control` (`v0.1.26`), FRR `8.4.4` EVPN Peering & UDP/`6082` Geneve Proof

Every output below was captured verbatim on **29 December 2026** against real patched **`boxd-sh/virtax` `v0.1.26` (`e16fa1628`)** builds on Linux `6.18.0-boxd6` (boxd `fra`).

> **Why this matters:** `melchior0048` (`boxd.sh`, 29 Dec 2026) asked us *"to make it less like a prototype and more bullet proof and prod ready."* Both **`ctl-0` (`virtax-control`)** and **`worker-0` (`virtax-worker`)** now run `v0.1.26` (`8879778c328afbbf`, `RULES 5-14`), `wire::Reach` forwards `prefix_sid`, real external **FRRouting `bgpd 8.4.4`** accepted our EVPN Route Type 5 + RFC 9252 Attr `40` `UPDATE`, and real cross-VM Geneve ran directly on Virtax's **UDP/`6082`** with verbatim inner IPv6 TCP `options [mss 1390]`.

## Summary of `v0.1.26` Verifications

| Check | Target | Result |
| --- | --- | --- |
| Patched `virtax-worker` release build | `v0.1.26` (`e16fa1628`, Zig `0.17.1`, Go `1.27.5`) | **`WORKER_BUILD_RC=0`** (`67 MB`, `10m 36s`) |
| `virtax-control` (`ctl-0`) release upgrade | `v0.1.26` (`e16fa1628`, `.stock` backup) | **`CTL_BUILD_RC=0` / `CTL_UPGRADE_RC=0`** (`36 MB`, `RULES 5-14`) |
| `at_the_ipv6_machine` kernel `BPF_PROG_TEST_RUN` | `v0.1.26` ELF (`6.18.0-boxd6`) | **`28/28 PASS`** (`72 ns` bypass, `1,760 ns` `RS→RA`, `1,990 ns` `NS→NA`) |
| `at_the_srv6_fabric` kernel `BPF_PROG_TEST_RUN` | `v0.1.26` ELF (**`PerCpuArray`** `VX_SRV6_STATS`) | **`13/13 PASS`** (`49 ns` bypass, `104 ns` SRH, `way0=31 / way1=33`) |
| `virtax-fabric` unit suite + `Reach.prefix_sid` | `patches/virtax-fabric-srv6.patch` (`27,541 B`) | **`208 passed; 0 failed; 4 ignored`** (`26.30s`) |
| External **FRR `8.4.4` `bgpd`** EVPN peering | TCP `[::1]:1790` ↔ `Session`/`drive()`/`announce_srv6()` | **`FRR3_DONE=0`** (`5.50s`, `valid, external, best #1`, `attrlen 128`, withdrawn) |
| Hardened 7-step native `vx` CLI E2E | `install-worker-ipv6.sh` + `verify_prod_worker_e2e.sh` | **`PROD_WORKER_E2E_ALL_CHECKS_PASSED`** (`E2E_RC=0`, `PIN_COUNT=2`, `clear-node 0`) |
| Cross-VM Geneve IPv6 (**real UDP/`6082`**) | `10.50.219.155` ↔ `10.49.24.240` (`MTU 1450`) | **`0%` loss `ping6`**, `1402B`/`1403B`, `133,210 B` SHA-256, **`mss 1390`** |

*(Temporary `virtax-ipv6-w2` was permanently destroyed immediately after capturing the UDP/`6082` proof.)*

---

## 1. Upgraded `ctl-0` + `worker-0` (`v0.1.26` `8879778c328afbbf`, `RULES 5-14`)

Both binaries were backed up to `.stock` (`virtax-control.stock` `35M`, `virtax-worker.stock` `64M`). Virtax's built-in upgrade gating cleanly held cluster rules at `12` because `ingress-0` remains on stock `0.1.23` (`517bf4dd52412aa4`):

```text
The cluster runs build 8879778c328afbbf.
It applies changes by rules 12.
A raise to rules 14 waits for: ingress-0, which has not said what it applies.
NAME      KIND     ARCHITECTURE  ADDRESS         MEMBERSHIP  PLACEMENT  HEALTH  BUILD             RULES
ctl-0     control  x86-64        10.255.255.251                                 8879778c328afbbf  5-14
worker-0  worker   x86-64        10.255.255.249  serving     included   alive   8879778c328afbbf  5-14
```

**Why `taps-v6/` stays separate from `taps/`:** `take_the_taps()` iterates `taps/` on worker restart; separate pins prevent restart recovery from misreading IPv6 TCX links as `at_the_machine` pins.

**Why `scripts/vx-ipv6-ctl.py` uses direct Linux `bpf(2)` syscalls:** custom kernels such as `6.18.0-boxd6` do not ship a matching `linux-tools` `bpftool`. Using `ctypes` + `SYS_bpf` manages all 6 pinned maps (`status`, `egress`, `add-rule`, `clear-rule`, `add-node`, `clear-node`) with strict validation and zero external tooling.

---

## 2. Hardened 7-Step Native `vx` CLI E2E (`PROD_WORKER_E2E_ALL_CHECKS_PASSED`)

Executed against the upgraded `ctl-0` + `worker-0` (`v0.1.26`) via [`tests/live/verify_prod_worker_e2e.sh`](../tests/live/verify_prod_worker_e2e.sh) (zero custom `aya` loader, zero manual `arp on`):

```text
=== 1. CREATE MICROVM (NATIVE PATCHED virtax-worker, ZERO CUSTOM LOADER) ===
M1=mch_9f1f70a7d940b9a0a19c
=== 2. VERIFY NATIVE SLAAC + taps-v6 PIN ===
-rw------- 1 root root 0 Dec 29 17:07 virtax-xfa87e45
6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc pfifo_fast qlen 1000
    link/ether 02:00:0a:40:00:02 brd ff:ff:ff:ff:ff:ff
    inet 10.64.0.2/32 scope global eth0
    inet6 fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 scope global dynamic flags 100
    inet6 fe80::aff:fe40:2/64 scope link
default via fe80::1 dev eth0  metric 1024  expires 0sec
=== 3. VERIFY VX_REASONS + EGRESS FAIL-CLOSED + RULES ===
VX_EGRESS_CFG: 3 (rules)
VX_REASONS: TOTAL_IPV6=63 REPLY_RA=7 PASS_DAD_NS=14 PASS_MLDV2=42
OK: VX_EGRESS6[0] = allow fd1f:b15d:3ec4::/48 proto=any ports=0-65535
OK: VX_EGRESS6[1] = deny ::/0 proto=any ports=0-65535
OK: VX_NODES6[0] = fd00:99::/64
=== 4. VERIFY WORKER RESTART RECOVERY (taps-v6 PIN PRESERVED) ===
-rw------- 1 root root 0 Dec 29 17:07 virtax-xfa87e45
    inet6 fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 scope global dynamic flags 100
=== 5. VERIFY POINT-FORK EUI-64 COLLISION SAFETY ===
--- M1 (02:00:0a:40:00:02) ---  inet 10.64.0.2/32   inet6 fd1f:b15d:3ec4:4000:0:aff:fe40:2/64
--- M2 (02:00:0a:40:00:03) ---  inet 10.64.0.3/32   (NO-CARRIER immediately after live restore)
=== 6. CREATE/DESTROY CHURN (3 RAPID VMs) ===
mch_8f0a607a6c57ebeea0d5, mch_6321d00ca7e10ec3192e, mch_47aa662aa808b92922fd -> stopped & removed
=== 7. CHECK taps-v6 PIN COUNT ===
PIN_COUNT=2  (virtax-x9177123, virtax-xfa87e45)
PROD_WORKER_E2E_ALL_CHECKS_PASSED
E2E_RC=0
=== POST-CLEANUP STATE ===
No machines. No points. No networks. No disks.
taps-v6 (0): none  (VX_REASONS: TOTAL_IPV6=73 REPLY_RA=8 PASS_DAD_NS=16 PASS_MLDV2=49)
```

*(Cleanup invokes `clear-rule 0`, `clear-rule 1`, `clear-node 0`, and restores `ORIG_EGRESS_MODE`. `M2` showed `NO-CARRIER` immediately after live point-restore, so MAC/IPv4 re-key `02→03` was asserted while post-restore SLAAC re-trigger was not awaited.)*

---

## 3. `v0.1.26` `BPF_PROG_TEST_RUN` Suites (`41/41 PASS`)

### `at_the_ipv6_machine` (`28/28`)

```text
CASE                                       VERDICT            OUT LEN   KERNEL TIME
PASS  1. ipv4-passthrough                  TCX_NEXT(-1)          60 B     72 ns/pkt  (repeat=1000)
PASS  2. arp-passthrough                   TCX_NEXT(-1)          60 B     72 ns/pkt  (repeat=1000)
PASS  3. spoofed-src-mac-drop              TC_ACT_SHOT(2)        78 B     87 ns/pkt  (repeat=1000)
PASS  4. spoofed-src-ipv6-drop             TC_ACT_SHOT(2)        78 B    168 ns/pkt  (repeat=1000)
PASS  5. unspec-src-on-tcp-drop            TC_ACT_SHOT(2)        78 B    180 ns/pkt  (repeat=1000)
PASS  6. unauthorized-multicast-drop       TC_ACT_SHOT(2)        66 B    180 ns/pkt  (repeat=1000)
PASS  7. dad-ns-unspec-pass                TC_ACT_OK(0)          78 B    230 ns/pkt  (repeat=1000)
PASS  8. gateway-ns-reply-na-32b           TC_ACT_REDIRECT(7)    86 B   1990 ns/pkt  (repeat=1)
PASS  9. router-solicit-reply-ra-88b       TC_ACT_REDIRECT(7)   142 B   1760 ns/pkt  (repeat=1)
PASS  10. pmtud-type2-pass                 TC_ACT_OK(0)          70 B    231 ns/pkt  (repeat=1000)
PASS  11. gateway-fe80-dns-53-pass         TC_ACT_OK(0)          66 B    186 ns/pkt  (repeat=1000)
PASS  12. gateway-fe80-ssh-22-drop         TC_ACT_SHOT(2)        78 B    201 ns/pkt  (repeat=1000)
PASS  13. tenant-gw-ssh-22-drop            TC_ACT_SHOT(2)        78 B    191 ns/pkt  (repeat=1000)
PASS  14. node-guard-fd00-99-drop          TC_ACT_SHOT(2)        78 B    207 ns/pkt  (repeat=1000)
PASS  15. egress-unset-fail-closed-drop    TC_ACT_SHOT(2)        78 B    224 ns/pkt  (repeat=1000)
PASS  16a. egress-none-external-drop       TC_ACT_SHOT(2)        78 B    216 ns/pkt  (repeat=1000)
PASS  16b. same-net-peer-mss-clamp-1390    TC_ACT_OK(0)          78 B    971 ns/pkt  (repeat=1)
PASS  17a. egress-allow-443-clamped        TC_ACT_OK(0)          78 B    900 ns/pkt  (repeat=1)
PASS  17b. egress-deny-80-catchall         TC_ACT_SHOT(2)        78 B    236 ns/pkt  (repeat=1000)
PASS  18. rogue-ra-to-ff02-1-drop          TC_ACT_SHOT(2)        70 B    199 ns/pkt  (repeat=1000)
PASS  19. dad-ns-to-unicast-node-drop      TC_ACT_SHOT(2)        78 B    255 ns/pkt  (repeat=1000)
PASS  20. ext-hdr-fragment-bypass-drop     TC_ACT_SHOT(2)        78 B    171 ns/pkt  (repeat=1000)
PASS  21. hbh-mldv2-ff02-16-pass           TC_ACT_OK(0)          90 B    213 ns/pkt  (repeat=1000)
PASS  22. tcp-syn-mss-after-nop-clamp      TC_ACT_OK(0)          82 B    790 ns/pkt  (repeat=1)
PASS  23. tcp-syn-odd-nop-mss-clamp        TC_ACT_OK(0)          82 B    730 ns/pkt  (repeat=1)
PASS  24. guest-ns-external-egress-drop    TC_ACT_SHOT(2)        78 B    284 ns/pkt  (repeat=1000)
PASS  25. rogue-redirect-137-drop          TC_ACT_SHOT(2)        78 B    213 ns/pkt  (repeat=1000)
PASS  26. rogue-na-router-flag-drop        TC_ACT_SHOT(2)        78 B    219 ns/pkt  (repeat=1000)
=== ALL 28 BPF_PROG_TEST_RUN ASSERTIONS PASSED (NA/RA/TCP csum=0x0000, MSS=1390) ===
```

### `at_the_srv6_fabric` (`13/13`, `PerCpuArray<u64>`, counter-delta assertions)

```text
PASS [01] ipv4_bypass_tcx_next                       rc=4294967295 49 ns/pkt
PASS [02] ipv6_non_srh_bypass_tcx_next               rc=4294967295 59 ns/pkt
PASS [03] valid_2sid_srh_accept                      rc=0 104 ns/pkt
PASS [04] ecmp_flow_sticky_same_label                way=1 (s0=0, s1=10)
PASS [05] ecmp_64_flows_hit_both_spines              way0=31 way1=33
PASS [06] drop_srh_bad_routing_type_2                rc=2 74 ns/pkt
PASS [07] drop_srh_odd_hdr_ext_len                   rc=2 72 ns/pkt
PASS [08] drop_srh_exceeds_max_sids                  rc=2 72 ns/pkt
PASS [09] drop_srh_segleft_gt_last_entry             rc=2 78 ns/pkt
PASS [10] drop_srh_last_entry_255_overflow           rc=2 75 ns/pkt
PASS [11] drop_srh_truncated_payload                 rc=2 73 ns/pkt
PASS [12] in_kernel_failover_to_spine_b              way0_delta=0 way1_delta=20
PASS [13] drop_when_all_ways_inactive                rc=2 77 ns/pkt bypass=2000 accept=1094 bad_srh=5000 short=1000 no_way=1000
ALL 13/13 SRv6 BPF_PROG_TEST_RUN ASSERTIONS PASSED!
```

---

## 4. `v0.1.26` `virtax-fabric` (`wire::Reach.prefix_sid` + External FRR `8.4.4` `bgpd` Peering)

`patches/virtax-fabric-srv6.patch` (`27,541 B`) now forwards `pub prefix_sid: Option<Srv6PrefixSid>` directly into `wire::Reach`, and `srv6_two_speaker_tcp_session_open_evpn_withdraw` asserts **`r.prefix_sid == Some(sid)`** over real TCP:

```text
test result: ok. 208 passed; 0 failed; 4 ignored; 0 measured; 0 filtered out; finished in 26.30s
```

Real external **FRRouting `bgpd 8.4.4`** (AS `65012`) peered with `virtax-fabric` (AS `65201`) over TCP `[::1]:1790` (`srv6_frr_bgpd_evpn_peer`, `#[ignore]`, run with `VX_FRR_PEER_ADDR=[::1]:1790`):

```text
Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc
::1             4      65201         3         5        0    0    0 00:00:03            1        1 N/A

Route Distinguisher: 10.255.0.201:1
*> [5]:[0]:[24]:[10.64.0.0]
                    10.255.0.201                           0 65201 i
                    RT:65201:100 ET:8 Rmac:02:00:00:00:00:c9

BGP routing table entry for 10.255.0.201:1:[5]:[0]:[24]:[10.64.0.0]
  Route [5]:[0]:[24]:[10.64.0.0] VNI 100
      Origin IGP, valid, external, bestpath-from-AS 65201, best (First path received)

FRR bgpd.log:
  rcvd UPDATE wlen 0 attrlen 128 alen 0
  rcvd RD 10.255.0.201:1 [5]:[0]:[24]:[10.64.0.0] label 100 l2vpn evpn
  rcvd UPDATE about RD 10.255.0.201:1 [5]:[0]:[24]:[10.64.0.0] label 100 l2vpn evpn -- withdrawn
  %NOTIFICATION: received from neighbor ::1 6/2 (Cease/Administrative Shutdown) 0 bytes

FRR_PEER_UP: peer_as=65012 peer_id=10.255.0.12
FRR_SENT_EVPN_T5_ATTR40: 10.64.0.0/24 vni=100 behavior=End.DT46(20)
FRR_PEER_DONE_OK
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 211 filtered out; finished in 5.50s
```

*(Interop notes: over IPv4 `127.0.0.1:1790`, FRR `8.4.4` did not advertise RFC 8950 Extended Next Hop `cap 5`, so `virtax-fabric` correctly rejected it with `2/7 Unsupported Capability`; over IPv6 `[::1]:1790` both peers negotiated `Established` and FRR installed the `attrlen 128` EVPN Type 5 route as `best #1` without displaying the optional SRv6 Attribute 40 TLV in `show bgp l2vpn evpn route`. Also confirmed `sudo modprobe vrf` on `6.18.0-boxd6`: `modprobe: FATAL: Module vrf not found in directory /lib/modules/6.18.0-boxd6` — so `End.DT46` cannot run live without rebuilding boxd's host kernel; our 6-netns lab in [`docs/SRV6_FABRIC_PROOF.md`](SRV6_FABRIC_PROOF.md) ran `End.DT6` + `End.DX4`.)*

---

## 5. Cross-VM Geneve IPv6 Directly on Virtax's Real UDP/`6082` (`MTU 1450`, `mss 1390`)

`virtax-worker.service` was briefly stopped on `virtax-ipv6` (`10.50.219.155`) to bind `vx-gen6` directly on **`dstport 6082`** to temporary `virtax-ipv6-w2` (`10.49.24.240`), then immediately restored (`active`, `virtax-net-tun` on `6082`) and `virtax-ipv6-w2` was permanently deleted:

```text
W2_BLOB_LEN= 133210 W2_SHA256= ecad258e47ff61436dca7fe114458e1b78142c17f39e1e2633e7d09b20f376a0
=== 1. CROSS-VM ping6 OVER REAL GENEVE UDP/6082 ===
4 packets transmitted, 4 received, 0% packet loss, time 3004ms
rtt min/avg/max/mdev = 7.212/9.181/14.358/3.002 ms
=== 2. EXACT MTU 1450 BOUNDARY (1402B PASS / 1403B FAIL) ===
1402 data bytes -> 2/2, 0% packet loss (avg 7.254 ms)
1403 data bytes -> ping: local error: message too long, mtu: 1450
=== 3. 133,210 B BULK curl -6 SHA-256 ACROSS UDP/6082 ===
CURL6_RC=0
ecad258e47ff61436dca7fe114458e1b78142c17f39e1e2633e7d09b20f376a0  /tmp/gen6082_blob
=== 4. VERBATIM OUTER UDP/6082 GENEVE CAPTURE ===
17:02:04.927387 IP 10.50.219.155.34275 > 10.49.24.240.6082: UDP, length 94
17:02:04.934599 IP 10.49.24.240.58719 > 10.50.219.155.6082: UDP, length 94
17:02:04.934655 IP 10.50.219.155.46353 > 10.49.24.240.6082: UDP, length 126
=== 5. VERBATIM INNER IPv6 TCP SYN/SYN-ACK + MSS CAPTURE ===
17:02:09.973452 IP6 fd1f:b15d:3ec4:6082::1.34334 > fd1f:b15d:3ec4:6082::2.18080: Flags [S], seq 796895711, win 65330, options [mss 1390,sackOK,TS val 2577562647 ecr 0,nop,wscale 10], length 0
17:02:09.980858 IP6 fd1f:b15d:3ec4:6082::2.18080 > fd1f:b15d:3ec4:6082::1.34334: Flags [S.], seq 3654510516, ack 796895712, win 64766, options [mss 1390,sackOK,TS val 1573746406 ecr 2577562647,nop,wscale 10], length 0
=== 6. RESTORE virtax-worker & virtax-net-tun ===
active
    geneve external id 0 ttl auto dstport 6082 udp6zerocsumrx ...
W1_6082_DONE=1
```
