# Live Virtax 0.1.23 Proof (`virtax-ipv6` on boxd `fra`)

Captured verbatim on **27 December 2026** from a real, live single-node Virtax cluster running on a `4 vCPU / 16 GiB` boxd VM (region `fra`, IDs redacted prior to public push).

## Host Environment
- Kernel: `6.18.0-boxd6` (`x86_64`)
- KVM: `/dev/kvm` (`crw-rw---- 1 root kvm 10, 232`)
- `vhost-net`: `/dev/vhost-net` (`crw-rw---- 1 root kvm 10, 238`)
- BPF filesystem: `bpf on /sys/fs/bpf`
- Host memory module: `virtax-host-dkms_0.1.23_all.deb` built via DKMS — **ABI 2** loaded
- Virtax build: **`517bf4dd52412aa4`**, rules **`12`**
- Cluster nodes:
  ```text
  NAME      KIND     ARCHITECTURE  ADDRESS         MEMBERSHIP  PLACEMENT  HEALTH  BUILD             RULES
  ctl-0     control  x86-64        10.255.255.251                                 517bf4dd52412aa4  5-12
  worker-0  worker   x86-64        10.255.255.249  serving     included   alive   517bf4dd52412aa4  5-12
  ```
- API key minted via `virtax-install` into `~/virtax-one/.virtax-state/api-key` (69 bytes, redacted; synced to local `.env` and `web/.env.local`, both gitignored).

## Real MicroVM Boot & Live IPv6 Smoking Gun (`mch_2c79fc0c70916c4d0308`)
Commands executed live via `vx`:
```text
NET=net_b1370af73687d34eb29d
BOOT=dsk_c881ef0660dfd21a41ab
The disk dsk_c881ef0660dfd21a41ab is ready.
M=mch_2c79fc0c70916c4d0308
Linux v6-vm-1 6.18.66 #1 SMP PREEMPT_DYNAMIC Mon Nov 30 11:54:05 UTC 2026 x86_64 GNU/Linux
```

`vx machine exec "$M" -- ip addr`:
```text
6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc pfifo_fast qlen 1000
    link/ether 02:00:0a:40:00:02 brd ff:ff:ff:ff:ff:ff
    inet 10.64.0.2/32 scope global eth0
       valid_lft forever preferred_lft forever
    inet6 fe80::aff:fe40:2/64 scope link tentative 
       valid_lft forever preferred_lft forever
```

### What This Proves Live
1. **Guest MTU is literally `1450`** on `eth0` — matching our `VIRTAX_IPV6_MTU = 1450` and `IPV6_TCP_MSS_CLAMP = 1390` constants exactly.
2. **Every stock Virtax microVM boots with IPv6 stuck in `tentative`:** `inet6 fe80::aff:fe40:2/64 scope link tentative` — because `worker/ebpf/src/arp.rs` only answers IPv4 ARP, never ICMPv6 DAD NS/NA or SLAAC RS/RA.
3. **Cleanup verified:** `mch_2c79fc0c70916c4d0308`, `dsk_c881ef0660dfd21a41ab`, and `net_b1370af73687d34eb29d` stopped and removed cleanly after capture.
4. **Automated script rerun verified:** `bash tests/live/verify_live_virtax.sh` later reproduced the exact same output (`eth0 mtu 1450`, `inet6 fe80::aff:fe40:2/64 scope link tentative`) on microVM `mch_8ab1ffca707431fb48c7` (featured on the `/` landing page) and cleaned up automatically.

## Update: Live eBPF `at_the_ipv6_machine` Attached End-to-End
On the same `virtax-ipv6` cluster, we attached our compiled `at_the_ipv6_machine` TCX ingress classifier (`Order::First`, sharing `/sys/fs/bpf/virtax-net` pinned maps) to a real Virtax `0.1.23` microVM tap (`mch_81ef5be79eeacf3f0dab`, `virtax-xe604e43`) and verified **7 µs inline `RS → 88B RA`**, SLAAC autoconfiguration (`fd1f:b15d:3ec4:4000:0:aff:fe40:2/64`), `tentative` cleared, **`ping6` 0% loss**, and **HTTP/IPv6 `200 OK` (`vx-ipv6-live-ok`)**. Full verbatim capture: [`docs/LIVE_EBPF_PROOF.md`](LIVE_EBPF_PROOF.md).

## Extra Install Observation on `6.18.0-boxd6` (No Upstream Issue Filed)
1. `virtax-install up` on `6.18.0-boxd6` initially reported:
   `ingress 'ingress-0' did not listen on 10.255.255.250:7402 within 120 s` — with stderr `setting the network namespace "vx-ingress" failed: Invalid argument`, even though `virtax-ingress.service` **was** `active` and logged `listening at=10.255.255.250:7402`. Re-running upstream's exact probe (`sudo -n ss -N vx-ingress -ltnp`) after restart returned exit `0`, so we did **not** file a speculative GitHub issue.
2. `virtax-ingress` also logged repeated warnings from `netlink-packet-route`:
   `Specified IFLA_INET6_CONF NLA attribute holds more(most likely new kernel) data which is unknown to netlink-packet-route crate, expecting 236, got 240`.
