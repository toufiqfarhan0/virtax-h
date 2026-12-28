# Live Linux Kernel BPF Verifier & End-to-End Tap Proof (`6.18.0-boxd6`)

Verified on **27 December 2026** on `virtax-ipv6` (`boxd` `fra`, kernel `6.18.0-boxd6`, `nightly-2026-11-26`, `bpf-linker 0.13.0`, `aya 0.16`, upstream `boxd-sh/virtax` source commit `91f574d` running alongside stock `v0.1.23` cluster).

## Real Bugs & Verifier Rejections Caught & Fixed

1. **Unbounded checksum carry loop**
   - First attempt used `while (sum >> 16) != 0`.
   - Kernel verifier rejected it (`EINVAL` / `EFAULT`):
     ```text
     The sequence of 8193 jumps is too complex.
     verification time 1427031 usec
     processed 254889 insns (limit 1000000)
     ```
   - **Fix:** Replaced with a mathematically bounded 2-step constant-time carry fold (`sum = (sum & 0xffff) + (sum >> 16);` twice, zero loops).

2. **512-byte combined BPF call stack exceeded**
   - Calling `ndp::handle_ipv6` inside `at_the_machine` exceeded the kernel limit:
     ```text
     combined stack size of 2 calls is 784. Too large
     stack depth 464+312+0+16
     ```
   - **Fix:** Followed Virtax's exact upstream pattern from `at_the_connected_machine` (`worker/ebpf/src/main.rs`) — exported **`#[classifier] pub fn at_the_ipv6_machine`** as a companion TCX ingress classifier (`Order::First`) sharing `/sys/fs/bpf/virtax-net/{VIRTAX_CONFIG,VIRTAX_TAPS,VIRTAX_STAPS}`. Non-IPv6 frames return `TC_ACT_UNSPEC` (`TCX_NEXT`) and fall straight through to `at_the_machine`.

3. **6-argument non-inlined BPF call (`R11 is invalid`)**
   - Passing 6 parameters to `reply_na` exceeded the 5-register BPF calling convention (`R1`–`R5`).
   - **Fix:** Removed the redundant `target` parameter (always `GW_LL`) so both `reply_na` and `reply_ra` stay at 5 register arguments.

4. **Zeroed `config.gateway` MAC (`PACKET_OTHERHOST` drop)**
   - `tcpdump -nn -e` caught `02:00:00:00:00:00 > 02:00:0a:40:00:02` on synthesized RAs when `config.gateway == [0, 0, 0, 0]`, causing the host NIC to drop guest ICMPv6/TCP replies before `ip6_rcv`.
   - **Fix:** Added `gateway_mac(config, own)` falling back to `hardware([own[0], own[1], own[2], 1])` (`02:00:0a:40:00:01`, matching the real `virtax-*` tap MAC).

## Live Clean Build & Kernel Verifier Output

```text
   Compiling virtax-worker-ebpf v0.0.0 (/home/boxd/virtax-src/worker/ebpf)
    Finished `release` profile [optimized + debuginfo] target(s) in 1.31s
PASS: kernel BPF verifier ACCEPTED at_the_machine on Linux 6.18.0-boxd6!
PASS: kernel BPF verifier ACCEPTED at_the_ipv6_machine on Linux 6.18.0-boxd6!
```

## Live End-to-End MicroVM Proof (`mch_81ef5be79eeacf3f0dab` on `virtax-xe604e43`)

Attached live at `TCX ingress Order::First` via `aya` loader reusing `/sys/fs/bpf/virtax-net/{VIRTAX_CONFIG,VIRTAX_TAPS,VIRTAX_STAPS}` on a real Virtax `0.1.23` busybox microVM tap (`ifindex=17`, MAC `02:00:0a:40:00:01`, MTU `1450`), with host tap `arp on` + `fe80::1/64` + `fd1f:b15d:3ec4:4000::1/64` + Python IPv6 HTTP server on `:8095`.

### 1. Before eBPF Attach (Stock Virtax 0.1.23)
```text
6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc pfifo_fast qlen 1000
    inet6 fe80::aff:fe40:2/64 scope link tentative 
       valid_lft forever preferred_lft forever
```

### 2. After `at_the_ipv6_machine` Attached (Real Guest SLAAC, Route & Neighbor)
```text
6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qlen 1000
    inet6 fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 scope global dynamic flags 100 
       valid_lft 86398sec preferred_lft 14398sec
    inet6 fe80::aff:fe40:2/64 scope link 
       valid_lft forever preferred_lft forever

fe80::/64 dev eth0  metric 256 
default via fe80::1 dev eth0  metric 1024  expires 0sec

fe80::1 dev eth0 lladdr 02:00:0a:40:00:01 router used 0/0/0 probes 0 STALE
```

### 3. Real Guest `ping6` & HTTP/IPv6 (`wget`)
```text
--- fe80::1%eth0 ping statistics ---
2 packets transmitted, 2 packets received, 0% packet loss
round-trip min/avg/max = 0.203/0.210/0.217 ms

--- fd1f:b15d:3ec4:4000::1 ping statistics ---
3 packets transmitted, 3 packets received, 0% packet loss
round-trip min/avg/max = 0.140/0.224/0.338 ms

Connecting to [fd1f:b15d:3ec4:4000::1]:8095 ([fd1f:b15d:3ec4:4000::1]:8095)
  HTTP/1.0 200 OK
  Server: BaseHTTP/0.6 Python/3.12.3
  Content-Type: text/plain
  Content-Length: 16
vx-ipv6-live-ok
```

### 4. Wire Capture (`tcpdump -nn -e`) — 7 µs Inline eBPF `RS → 88B RA`
```text
18:51:29.469354 02:00:0a:40:00:02 > 33:33:ff:40:00:02, ethertype IPv6 (0x86dd), length 86: :: > ff02::1:ff40:2: ICMP6, neighbor solicitation, who has fe80::aff:fe40:2, length 32
18:51:30.493349 02:00:0a:40:00:02 > 33:33:00:00:00:02, ethertype IPv6 (0x86dd), length 70: fe80::aff:fe40:2 > ff02::2: ICMP6, router solicitation, length 16
18:51:30.493356 02:00:0a:40:00:01 > 02:00:0a:40:00:02, ethertype IPv6 (0x86dd), length 142: fe80::1 > fe80::aff:fe40:2: ICMP6, router advertisement, length 88
18:51:30.893308 02:00:0a:40:00:02 > 33:33:ff:40:00:02, ethertype IPv6 (0x86dd), length 86: :: > ff02::1:ff40:2: ICMP6, neighbor solicitation, who has fd1f:b15d:3ec4:4000:0:aff:fe40:2, length 32
18:51:32.691090 02:00:0a:40:00:02 > 02:00:0a:40:00:01, ethertype IPv6 (0x86dd), length 118: fe80::aff:fe40:2 > fe80::1: ICMP6, echo request, id 9, seq 0, length 64
18:51:32.691125 02:00:0a:40:00:01 > 02:00:0a:40:00:02, ethertype IPv6 (0x86dd), length 118: fe80::1 > fe80::aff:fe40:2: ICMP6, echo reply, id 9, seq 0, length 64
18:51:33.697611 02:00:0a:40:00:02 > 02:00:0a:40:00:01, ethertype IPv6 (0x86dd), length 118: fd1f:b15d:3ec4:4000:0:aff:fe40:2 > fd1f:b15d:3ec4:4000::1: ICMP6, echo request, id 10, seq 0, length 64
18:51:33.697626 02:00:0a:40:00:01 > 02:00:0a:40:00:02, ethertype IPv6 (0x86dd), length 118: fd1f:b15d:3ec4:4000::1 > fd1f:b15d:3ec4:4000:0:aff:fe40:2: ICMP6, echo reply, id 10, seq 0, length 64
```

### 5. eBPF Debug Map & Host `snmp6` Delta
```text
DBG [total, noconf, notap, matched_tap, redir(7), drop(2), ok(0), next(-1)] = [19, 0, 0, 19, 1, 0, 18, 0]
Icmp6InEchos:            0 -> 5
Icmp6OutEchoReplies:     0 -> 5
Icmp6InRouterSolicits:   0 -> 0  (answered inline in eBPF — never reached host userspace!)
Icmp6InNeighborSolicits: 0 -> 0
```
*Note: `mch_81ef5be79eeacf3f0dab`, `dsk_d38d53f4c8eb96ce84f5`, and `net_52bd0ca047977d19eeeb` were cleaned up automatically via `trap cleanup EXIT`.*

## Update: Verified Clean Build & Kernel Verifier Pass on `v0.1.25` (`b04059eb6`)
On **28 December 2026**, after upstream released `v0.1.24` and **`v0.1.25`** (cluster rules 13 — still containing `worker/network/tests/programs.rs:811:fn ipv6_is_dropped()`), we tested our exact patches in a detached `v0.1.25` worktree (`/tmp/virtax-0125`):
- `worker/ebpf/src/main.rs` is **byte-for-byte identical** between `v0.1.23` and `v0.1.25`.
- `worker/network/src/network.rs` shifted `Program::at_the_tap(scope)` from line `988` → **`1082`**; [`patches/virtax-worker-network-ipv6.patch`](../patches/virtax-worker-network-ipv6.patch) is now rebased to **`v0.1.25`**.
- Rebuilt and verified on `6.18.0-boxd6`:
```text
Preparing worktree (detached HEAD b04059eb6)
    Finished `release` profile [optimized + debuginfo] target(s) in 12.81s
PASS: kernel BPF verifier ACCEPTED at_the_machine on Linux 6.18.0-boxd6!
PASS: kernel BPF verifier ACCEPTED at_the_ipv6_machine on Linux 6.18.0-boxd6!
```

## Patch Files Saved in This Repo
- Diff against `boxd-sh/virtax` (`91f574d` & **`v0.1.25`** `b04059eb6`, identical): [`patches/virtax-worker-ebpf-ipv6.patch`](../patches/virtax-worker-ebpf-ipv6.patch)
- Reference `worker/network` attach diff (rebased to **`v0.1.25`**, line `1082`): [`patches/virtax-worker-network-ipv6.patch`](../patches/virtax-worker-network-ipv6.patch)
- Verified Aya eBPF module (`GPL-2.0-only`): [`patches/worker/ebpf/src/ndp_aya.rs`](../patches/worker/ebpf/src/ndp_aya.rs)

## Honest Scope Note
- **What ran live:** `at_the_ipv6_machine` was attached via an `aya 0.16` loader sharing `/sys/fs/bpf/virtax-net` pinned maps directly onto the live Virtax `0.1.23` tap (`virtax-xe604e43`), leaving the stock `/usr/local/bin/virtax-worker` binary untouched. The host tap had `arp on` + static IPv6 addresses/neighbor entries configured to answer L3 `ping6` and HTTP/IPv6 requests.
- **Not yet done:** compiling and swapping `/usr/local/bin/virtax-worker` using `patches/virtax-worker-network-ipv6.patch`, and multi-host `curl -6` across Geneve UDP/6082 (our boxd cluster is single-node).
