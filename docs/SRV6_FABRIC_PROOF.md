# SRv6 Active-Active Multi-Path Fabric, EVPN BGP & eBPF Proof (`vx-srv6-fabric`)

Built directly in response to **`laurci`'s** (Virtax CTO / lead judge) live Discord feedback on 28 December 2026:

> *"oh yeah! very useful to us / it's the type of thing we would do ourselves anyway / related to what i would like to see / check out srv6 / i would love to have multi-path fabric for the network / maybe even on top of the EVPN bgb announcer"*

When asked whether to use a single **`End.DT46`** SID per tenant network or separate **`End.DT4` / `End.DT6`** SIDs, `laurci` replied (`16:39`): *"i have no idea / didn't dig into it myself yet"*.

## Design Decision: `End.DT46` Default + `End.DT6` / `End.DX4` Fallback on `6.18.0-boxd6`

| Option | SIDs per Tenant / VNI | BGP Route Type 5 Updates | Kernel Support on `6.18.0-boxd6` |
| --- | --- | --- | --- |
| **`End.DT46` (Recommended)** | **1** (`behavior = 20`) | **1** per prefix/VNI | Needs `CONFIG_NET_VRF` (`vrftable`) — **absent** in `6.18.0-boxd6` (`ip link add ... type vrf` → `Error: Unknown device type.`) |
| `End.DT4` + `End.DT6` | **2** (`19` + `18`) | **2** | `End.DT6 table 254` works live; `End.DT4 table 254` returned `ICMP6 destination unreachable` without VRF |
| **`End.DT6` + `End.DX4` (Live Lab)** | **2** (`18` + `17`; lab SID tag `0x0400`) | **2** | **Both work live today with zero kernel rebuild** (`0%` loss, active-active ECMP!) |

- **Long-term recommendation for Virtax `fabric/`:** standardize on **`End.DT46`** (1× SID, 1× RFC 9252 BGP Attribute Type 40 per tenant VNI, half the BGP/FIB state; in eBPF decap it is just branching on inner IP version `4` vs `6`).
- **Today on `6.18.0-boxd6` (no kernel rebuild):** **`End.DT6 table 254`** (IPv6) + **`End.DX4 nh4`** (IPv4) both run natively across active-active 2-spine ECMP.

## Architecture & Upstream Mapping

```mermaid
flowchart TD
    GA["guest-a (MTU 1420)<br/>fd1f:b15d:3ec4:100::2 · 10.100.0.2"] --> W1["worker-1 (Native LWT ECMP, weight 1/1)<br/>End.DT6 :1:1200:64:: · End.DX4 :1:400:64::"]
    W1 -->|"ECMP 50% (SRH Type 4, SL=1)"| SA["spine-a (End, tag 0x01)<br/>:a01:100:1::"]
    W1 -->|"ECMP 50% (SRH Type 4, SL=1)"| SB["spine-b (End, tag 0x01)<br/>:b01:100:1::"]
    SA -->|"SL=0"| W2["worker-2<br/>End.DT6 :2:1200:64:: · End.DX4 :2:400:64::"]
    SB -->|"SL=0"| W2
    W2 --> GB["guest-b (MTU 1420)<br/>fd1f:b15d:3ec4:200::2:8097 · 10.200.0.2:8098"]
    BGP["patches/virtax-fabric-srv6.patch<br/>RFC 9252 Attr 40 (202/202 fabric tests)"] -.->|"EVPN Type 5 + Prefix-SID"| W1
    BPF["at_the_srv6_fabric (srv6_fabric.rs)<br/>13/13 BPF_PROG_TEST_RUN (41-77 ns)"] -.->|"SRH guard + MOST_WAYS=8"| W1
```

| Deliverable | Repo Path | Proof |
| --- | --- | --- |
| **1. Active-active dual-stack ECMP lab** | [`tests/live/verify_srv6_multipath.sh`](../tests/live/verify_srv6_multipath.sh) | **40/40 IPv6** (`273/250`) + **40/40 IPv4** (`247/273`) + failover (`ECMP_RC=0`) |
| **2. Real `boxd-sh/virtax` `v0.1.25` `fabric/` patch** | [`patches/virtax-fabric-srv6.patch`](../patches/virtax-fabric-srv6.patch) + [`crates/vx-srv6-fabric/`](../crates/vx-srv6-fabric/) | **`202 passed; 0 failed`** incl. loopback TCP `Attr 40` test |
| **3. Wired `at_the_srv6_fabric` eBPF classifier** | [`patches/worker/ebpf/src/srv6_fabric.rs`](../patches/worker/ebpf/src/srv6_fabric.rs) + [`tests/bpf_srv6_test_run/`](../tests/bpf_srv6_test_run/) | **`13/13` Linux `BPF_PROG_TEST_RUN`**, `1.68s` `bpfel-unknown-none`, 0 warnings |

---

## 1. Live Active-Active 2-Spine ECMP + Dual-Stack (`End.DT6` + `End.DX4`) + Failover

Executed live on Linux `6.18.0-boxd6` across 6 isolated network namespaces (`vx-sr-ga`, `vx-sr-w1`, `vx-sr-sa`, `vx-sr-sb`, `vx-sr-w2`, `vx-sr-gb`), tenant MTU `1420`, underlay MTU `1500` (IPv6-only underlay!), spine SID tag `0x01` matching `seg6local action End`, and `fib_multipath_hash_policy=1`.

```bash
sudo bash tests/live/verify_srv6_multipath.sh
```

### Verbatim Output (`ECMP_RC=0`)

```text
=== 0. CHECK KERNEL ACTIVE-ACTIVE ECMP ROUTE SUPPORT ===
V6_ECMP_MODE=native_nexthop_via_multipath
V4_ECMP_MODE=native_lwt_multipath
=== INSTALLED WORKER-1 SRv6 ROUTES ===
fd1f:b15d:3ec4:200::/64 metric 1024 pref medium
	nexthop  encap seg6 mode encap segs 2 [ fd1f:b15d:3ec4:a01:100:1:: fd1f:b15d:3ec4:2:1200:64:: ] via fd1f:b15d:3ec4:f1a::2 dev w1sa weight 1 
	nexthop  encap seg6 mode encap segs 2 [ fd1f:b15d:3ec4:b01:100:1:: fd1f:b15d:3ec4:2:1200:64:: ] via fd1f:b15d:3ec4:f1b::2 dev w1sb weight 1 
10.200.0.0/24 
	nexthop  encap seg6 mode encap segs 2 [ fd1f:b15d:3ec4:a01:100:1:: fd1f:b15d:3ec4:2:400:64:: ] via 169.254.1.2 dev w1sa weight 1 onlink 
	nexthop  encap seg6 mode encap segs 2 [ fd1f:b15d:3ec4:b01:100:1:: fd1f:b15d:3ec4:2:400:64:: ] via 169.254.1.3 dev w1sb weight 1 onlink 
=== 1. START SRH WIRE CAPTURE ON spine-a + DUAL-STACK HTTP SERVERS IN guest-b ===
HOST_SHA256=217899501460a037718f8127f5a41d8a072e205c68b21992923c83d719c9209d LEN=133210
HOST4_SHA256=217899501460a037718f8127f5a41d8a072e205c68b21992923c83d719c9209d LEN=133210
=== 2. ACTIVE-ACTIVE ECMP: 40 DISTINCT TCP/IPv6 FLOWS ACROSS BOTH SPINES ===
ECMP_V6_FLOWS_OK=40/40
ECMP_SPINE_A_DELTA: pkts=273 bytes=46340
ECMP_SPINE_B_DELTA: pkts=250 bytes=42426
=== 3. DUAL-STACK IPv4-IN-SRv6 (End.DX4 nh4): 40 ECMP FLOWS + ping4 + 133,210 B ===
ECMP_V4_FLOWS_OK=40/40
ECMP_V4_SPINE_A_DELTA: pkts=247
ECMP_V4_SPINE_B_DELTA: pkts=273
PING 10.200.0.2 (10.200.0.2) 56(84) bytes of data.
64 bytes from 10.200.0.2: icmp_seq=1 ttl=63 time=0.114 ms
64 bytes from 10.200.0.2: icmp_seq=2 ttl=63 time=0.107 ms
64 bytes from 10.200.0.2: icmp_seq=3 ttl=63 time=0.113 ms

--- 10.200.0.2 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2047ms
rtt min/avg/max/mdev = 0.107/0.111/0.114/0.003 ms
=== 4. PRIMARY IPv6 ping6 (End.DT6 table 254) ===
PING fd1f:b15d:3ec4:200::2 (fd1f:b15d:3ec4:200::2) 56 data bytes
64 bytes from fd1f:b15d:3ec4:200::2: icmp_seq=1 ttl=63 time=0.079 ms
64 bytes from fd1f:b15d:3ec4:200::2: icmp_seq=2 ttl=63 time=0.099 ms
64 bytes from fd1f:b15d:3ec4:200::2: icmp_seq=3 ttl=63 time=0.097 ms

--- fd1f:b15d:3ec4:200::2 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2045ms
rtt min/avg/max/mdev = 0.079/0.091/0.099/0.009 ms
=== 5. LIVE FAILOVER: BRING spine-a DOWN -> VERIFY IPv6 + IPv4 CONTINUE VIA spine-b ===
PING fd1f:b15d:3ec4:200::2 (fd1f:b15d:3ec4:200::2) 56 data bytes
64 bytes from fd1f:b15d:3ec4:200::2: icmp_seq=1 ttl=63 time=0.083 ms
64 bytes from fd1f:b15d:3ec4:200::2: icmp_seq=2 ttl=63 time=0.089 ms
64 bytes from fd1f:b15d:3ec4:200::2: icmp_seq=3 ttl=63 time=0.104 ms

--- fd1f:b15d:3ec4:200::2 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2027ms
rtt min/avg/max/mdev = 0.083/0.092/0.104/0.008 ms
PING 10.200.0.2 (10.200.0.2) 56(84) bytes of data.
64 bytes from 10.200.0.2: icmp_seq=1 ttl=63 time=0.103 ms
64 bytes from 10.200.0.2: icmp_seq=2 ttl=63 time=0.088 ms
64 bytes from 10.200.0.2: icmp_seq=3 ttl=63 time=0.108 ms

--- 10.200.0.2 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2045ms
rtt min/avg/max/mdev = 0.088/0.099/0.108/0.008 ms
FAILOVER_V6_LEN=133210 FAILOVER_V6_SHA256=217899501460a037718f8127f5a41d8a072e205c68b21992923c83d719c9209d
FAILOVER_V4_LEN=133210 FAILOVER_V4_SHA256=217899501460a037718f8127f5a41d8a072e205c68b21992923c83d719c9209d
AFTER_FAILOVER_SPINE_A: pkts=523 (delta=0) bytes=83833
AFTER_FAILOVER_SPINE_B: pkts=563 (delta=30) bytes=90242
=== 6. VERBATIM WIRE CAPTURE: SRH TYPE 4 (IPv6-IN-SRv6 + MSS 1360) ===
11:44:26.476457 IP6 (flowlabel 0x5ed65, hlim 63, next-header Routing (43) payload length: 120) fd1f:b15d:3ec4:f1a::1 > fd1f:b15d:3ec4:a01:100:1::: RT6 (len=4, type=4, segleft=1, last-entry=1, flags=0x0, tag=0, [0]fd1f:b15d:3ec4:2:1200:64::, [1]fd1f:b15d:3ec4:a01:100:1::) IP6 (flowlabel 0x5ed65, hlim 64, next-header TCP (6) payload length: 40) fd1f:b15d:3ec4:100::2.30000 > fd1f:b15d:3ec4:200::2.8097: Flags [S], cksum 0xddb5 (incorrect -> 0x0630), seq 2686253203, win 65280, options [mss 1360,sackOK,TS val 2721682925 ecr 0,nop,wscale 10], length 0
11:44:26.476569 IP6 (flowlabel 0x9b3d2, hlim 62, next-header Routing (43) payload length: 120) fd1f:b15d:3ec4:f2a::2 > fd1f:b15d:3ec4:1:1200:64::: RT6 (len=4, type=4, segleft=0, last-entry=1, flags=0x0, tag=0, [0]fd1f:b15d:3ec4:1:1200:64::, [1]fd1f:b15d:3ec4:a01:100:1::) IP6 (flowlabel 0x9b3d2, hlim 64, next-header TCP (6) payload length: 40) fd1f:b15d:3ec4:200::2.8097 > fd1f:b15d:3ec4:100::2.30000: Flags [S.], cksum 0xddb5 (incorrect -> 0xe2bb), seq 843731477, ack 2686253204, win 64704, options [mss 1360,sackOK,TS val 4198868733 ecr 2721682925,nop,wscale 10], length 0
=== ALL_ASSERTIONS_PASSED (HOST_SHA256=217899501460a037718f8127f5a41d8a072e205c68b21992923c83d719c9209d) ===
ECMP_RC=0
```

Post-`EXIT` verification (`ip netns list | grep vx-sr- || echo NONE`):

```text
NONE
```

---

## 2. Real `boxd-sh/virtax` `v0.1.25` `fabric/` EVPN BGP Integration

Saved as [`patches/virtax-fabric-srv6.patch`](../patches/virtax-fabric-srv6.patch) (`17,559` bytes, SPDX matching `boxd-sh/virtax` `v0.1.25` `REUSE.toml` Core license):

- `fabric/src/codec.rs`: adds `PREFIX_SID = 40` (`OPTIONAL | TRANSITIVE`, auto `EXTENDED_LENGTH`), `Srv6SidStructure` (`48/16/32/32`, transposition check), `Srv6PrefixSid`, and `Update::prefix_sid`.
- `fabric/src/codec/read.rs`: decodes RFC 9252 SRv6 L3 Service TLV (`5`) → SID Info Sub-TLV (`1`) → optional SID Structure Sub-Sub-TLV (`1`), **skips unknown TLVs/Sub-TLVs/Sub-Sub-TLVs**, returns `Ok(None)` for valid non-L3-Service TLVs (e.g. Label-Index TLV `1`), and applies RFC 7606 treat-as-withdraw only on malformed/truncated Attribute `40`.
- `fabric/src/wire.rs`: adds `announce_srv6(own, prefixes, sid)` emitting real EVPN Route Type 5 `UPDATE`s carrying RFC 9252 Attribute `40` (e.g. `End.DT46 = 20`).
- `fabric/src/codec_tests.rs`: adds `srv6_prefix_sid_attr40_loopback_tcp_and_unknown_subtlv` covering (1) real `TcpListener` ↔ `TcpStream` socket round-trip, (2) injected unknown Sub-Sub-TLV (`type=99`) skipping, (3) valid Label-Index-only Attribute `40` (`Taken`, not withdrawn), and (4) truncated Attribute `40` RFC 7606 treat-as-withdraw.

```text
test result: ok. 202 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 25.41s
=== PATCH LEN=17372 ===
```

*(Diff size is `17,372` bytes before adding the 2-line SPDX header in `patches/virtax-fabric-srv6.patch` = `17,559` bytes.)*

---

## 3. Wired `at_the_srv6_fabric` eBPF Classifier + Linux `BPF_PROG_TEST_RUN` (`13/13`)

`patches/worker/ebpf/src/srv6_fabric.rs` (`GPL-2.0-only`) is wired directly into `#[classifier] pub fn at_the_srv6_fabric(ctx: TcContext) -> i32` in `worker/ebpf/src/main.rs` (`v0.1.25`, `bpfel-unknown-none`, `nightly-2026-11-26`):

```text
=== BPF BUILD RC=0 ===
   Compiling virtax-worker-ebpf v0.0.0 (/tmp/virtax-0125/worker/ebpf)
    Finished `release` profile [optimized + debuginfo] target(s) in 1.68s
```

Executed via [`tests/bpf_srv6_test_run/`](../tests/bpf_srv6_test_run/) on isolated `VX_SRV6_WAYS` & `VX_SRV6_STATS` maps (`SRV6 BPF_PROG_TEST_RUN RC=0`, RFC 8200 flow label at `b[15..=17]`, lazy `bpf_get_hash_recalc()`):

```text
PASS [01] ipv4_bypass_tcx_next                       rc=4294967295 41 ns/pkt
PASS [02] ipv6_non_srh_bypass_tcx_next               rc=4294967295 56 ns/pkt
PASS [03] valid_2sid_srh_accept                      rc=0 77 ns/pkt
PASS [04] ecmp_flow_sticky_same_label                way=1 (10/10)
PASS [05] ecmp_64_flows_hit_both_spines              way0=31 way1=33
PASS [06] drop_srh_bad_routing_type_2                rc=2 71 ns/pkt
PASS [07] drop_srh_odd_hdr_ext_len                   rc=2 71 ns/pkt
PASS [08] drop_srh_exceeds_max_sids                  rc=2 71 ns/pkt
PASS [09] drop_srh_segleft_gt_last_entry             rc=2 72 ns/pkt
PASS [10] drop_srh_last_entry_255_overflow           rc=2 72 ns/pkt
PASS [11] drop_srh_truncated_payload                 rc=2 73 ns/pkt
PASS [12] in_kernel_failover_to_spine_b              20/20 flows -> way=1
PASS [13] drop_when_all_ways_inactive                rc=2 76 ns/pkt bypass=2000 accept=1094 bad_srh=5000 short=1000 no_way=1000

ALL 13/13 SRv6 BPF_PROG_TEST_RUN ASSERTIONS PASSED!
```

## Notes for Reviewers

- **`veth` checksum offload in `tcpdump`:** `cksum 0xddb5 (incorrect -> ...)` on the TCP SYN/SYN-ACK is normal Linux TX checksum offload inside `veth` pairs — all `80` (`40` IPv6 + `40` IPv4) primary transfers and both failover transfers matched `HOST_SHA256` (`133,210 B`) byte-for-byte.
- **Why `End.DX4` instead of `End.DT4` in the live lab:** `6.18.0-boxd6` lacks `CONFIG_NET_VRF`; a minimal `End.DT4 table 254` probe received the SRv6 packet on the wire and returned `ICMP6 destination unreachable`, whereas `End.DX4 nh4 <guest-ip>` passed `0%` loss (`0.088–0.114 ms` IPv4 RTT; `0.079–0.114 ms` combined IPv6+IPv4) and `40/40` active-active ECMP flows with zero kernel rebuild.
- **Scope:** live SRv6 forwarding ran natively across 6 Linux network namespaces (not replacing `virtax-worker`'s Geneve tunnel on a 2-node cluster); `patches/virtax-fabric-srv6.patch` was verified with `202/202` `virtax-fabric` unit tests + loopback TCP `UPDATE` transport (not peered against an external production ToR switch); `at_the_srv6_fabric` passed the live `6.18.0-boxd6` BPF verifier and `13/13` `BPF_PROG_TEST_RUN` assertions on isolated maps.
