# Live Hardened eBPF, 133 KB Bulk HTTP/IPv6 & Point-Fork Proof

Captured verbatim on **28 December 2026** on `virtax-ipv6` (`boxd` `fra`, kernel `6.18.0-boxd6`, live Virtax `0.1.23` cluster running our hardened **`v0.1.25`-compiled** `at_the_ipv6_machine` ELF at `TCX ingress Order::First`).

## 1. Live Hardened Tap Proof (`mch_444c86b89f2b672d8636`, `virtax-xe76669d`, `ifindex=19`)

Host endpoint placed at `fd1f:b15d:3ec4:4000::10:8095` (deliberately **not** gateway `::1`, so the gateway guard stays active on `::1` and `fe80::1`). `VX_EGRESS_CFG[0] = 2` (`Everything`), `VX_NODES6[0] = fd00:99::/64`.

### SLAAC + 133,200-Byte Bulk HTTP/IPv6 (~96 Full 1450 B Packets)
```text
HOST_SHA256=1209fa3701da7ac9be50bc4e38a7ee8e35aefab8ea313407fd6acbe7e0c70a42 LEN=133200
6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qlen 1000
    inet6 fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 scope global dynamic flags 100 
       valid_lft 86397sec preferred_lft 14397sec
    inet6 fe80::aff:fe40:2/64 scope link 
       valid_lft forever preferred_lft forever
--- GUEST BULK SHA256 (to peer ::10:8095, NOT gw ::1) ---
133200 /tmp/b
1209fa3701da7ac9be50bc4e38a7ee8e35aefab8ea313407fd6acbe7e0c70a42  /tmp/b
```

### Live In-Kernel Adversarial Blocks (Inside Guest MicroVM)
```text
--- TEST gw fe80::1:22 (expect DROP_GW_PORT) ---
Connecting to [fe80::1%eth0]:22 ([fe80::1%eth0]:22)
wget: download timed out
BLOCKED_FE80_22_OK
--- TEST tenant gw ::1:8095 (expect DROP_GW_PORT) ---
Connecting to [fd1f:b15d:3ec4:4000::1]:8095 ([fd1f:b15d:3ec4:4000::1]:8095)
wget: download timed out
BLOCKED_TENANT_GW_8095_OK
--- TEST node-guard fd00:99::1:443 (expect DROP_NODE_GUARD) ---
Connecting to [fd00:99::1]:443 ([fd00:99::1]:443)
wget: download timed out
BLOCKED_NODE_GUARD_OK
```

### Kernel `VX_REASONS` Map (Verbatim)
```text
ATTACHED_HARDENED on ifindex=19
=== LIVE VX_REASONS ===
  TOTAL_IPV6: 31
  DROP_SPOOF_SRC_IP: 3
  DROP_MULTICAST: 4
  REPLY_RA: 2
  REPLY_NA: 1
  PASS_DAD_NS: 3
  DROP_GW_PORT: 4
  DROP_NODE_GUARD: 2
  PASS_EGRESS_ALLOW: 12
```

### Wire Capture (`tcpdump -nn -e`) — 7 µs Inline `RS → 88B RA` & `options [mss 1390]`
```text
10:43:32.510208 02:00:0a:40:00:02 > 33:33:00:00:00:02, ethertype IPv6 (0x86dd), length 70: fe80::aff:fe40:2 > ff02::2: ICMP6, router solicitation, length 16
10:43:32.510215 02:00:0a:40:00:01 > 02:00:0a:40:00:02, ethertype IPv6 (0x86dd), length 142: fe80::1 > fe80::aff:fe40:2: ICMP6, router advertisement, length 88
10:43:33.918200 02:00:0a:40:00:02 > 33:33:00:00:00:02, ethertype IPv6 (0x86dd), length 70: fe80::aff:fe40:2 > ff02::2: ICMP6, router solicitation, length 16
10:43:33.918207 02:00:0a:40:00:01 > 02:00:0a:40:00:02, ethertype IPv6 (0x86dd), length 142: fe80::1 > fe80::aff:fe40:2: ICMP6, router advertisement, length 88
10:43:37.754572 02:00:0a:40:00:02 > 02:00:0a:40:00:01, ethertype IPv6 (0x86dd), length 94: fd1f:b15d:3ec4:4000:0:aff:fe40:2.45456 > fd1f:b15d:3ec4:4000::10.8095: Flags [S], seq 1744679718, win 65330, options [mss 1390,sackOK,TS val 3776686388 ecr 0,nop,wscale 7], length 0
10:43:37.754630 02:00:0a:40:00:01 > 02:00:0a:40:00:02, ethertype IPv6 (0x86dd), length 94: fd1f:b15d:3ec4:4000::10.8095 > fd1f:b15d:3ec4:4000:0:aff:fe40:2.45456: Flags [S.], seq 299906442, ack 1744679719, win 64766, options [mss 1390,sackOK,TS val 3297782245 ecr 3776686388,nop,wscale 10], length 0
```

## 2. Live Point-Fork IPv6 / MAC Re-Keying Proof

Captured `M1 = mch_afd4c9a3173fafe4ae86` at point `pnt_c460ee055a6d0bb0e43f`, copied its boot disk, and booted `M2 = mch_c808d1a00e1f4729c5fd` from `--point`:

```text
=== M1 eth0 ===
6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc pfifo_fast qlen 1000
    link/ether 02:00:0a:40:00:02 brd ff:ff:ff:ff:ff:ff
    inet 10.64.0.2/32 scope global eth0
    inet6 fe80::aff:fe40:2/64 scope link 
=== M2 eth0 (forked from pnt_c460ee055a6d0bb0e43f) ===
6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc pfifo_fast qlen 1000
    link/ether 02:00:0a:40:00:03 brd ff:ff:ff:ff:ff:ff
    inet 10.64.0.3/32 scope global eth0
    inet6 fe80::aff:fe40:3/64 scope link tentative 
```
**Key finding:** Virtax automatically assigns a **fresh IPv4 (`10.64.0.3`) and MAC (`02:00:0a:40:00:03`)** to the forked VM, so EUI-64 `/128` ULA and `fe80::` addresses are **automatically collision-free** across point forks.

## 3. Zero Leftover Resources Verified
After automatic cleanup + removing the temporary fork disk copy (`dsk_64f7a0eb43c2fe07a680`):
```text
MACHINES: No machines.
POINTS:   No points.
NETWORKS: No networks.
DISKS:    No disks.
```

## Honest Scope Notes
- **Note on TCP MSS in the live capture:** `options [mss 1390]` above was offered **natively** by the guest Linux kernel because `eth0` already runs `mtu 1450` (so `R_MSS_CLAMPED` stayed `0` and is absent from `VX_REASONS`). Active `1440 → 1390` clamping (even offset 20, after 2 `NOP`s, and odd-aligned after 1 `NOP`) is verified directly in kernel space by [`docs/BPF_TEST_RUN_PROOF.md`](BPF_TEST_RUN_PROOF.md) cases `16b`, `17a`, `22`, and `23`.
- **Host tap note:** this live capture ran the earlier hardened build (before adding the Hop-by-Hop MLDv2 handler — so `next_hdr = 0` frames entered the non-ICMPv6 branch and hit `dst_ip[0] == 0xff`, incrementing `DROP_MULTICAST: 4`; fixed and verified in [`docs/BPF_TEST_RUN_PROOF.md`](BPF_TEST_RUN_PROOF.md) case `21`). Host tap L3 test endpoint (`fd1f:b15d:3ec4:4000::10`) used `arp on` + static IPv6/neighbor entries on the host tap during this single-node proof; note upstream `origin/main` commit `f65259230` (`#74`) disables host-generated IPv6 on taps so the host leaks nothing into guest taps.
- **Ingress vs. internal MSS:** internal Virtax MTU `1450` gives **`1390`** (`1450 - 40 - 20`), whereas Virtax's public-port ingress clamps further to **`1360`** (`docs.virtax.dev/internals/ingress.md`) because external `Packet Too Big` messages stop at the public address.
- **Worker binary:** stock `/usr/local/bin/virtax-worker` binary was kept untouched; multi-node Geneve UDP/6082 `curl -6` requires a 2-node cluster.
