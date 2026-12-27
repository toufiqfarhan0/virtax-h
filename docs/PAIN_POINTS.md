# Real-World IPv6 microVM Pain Points (No AI Slop)

Sourced directly from Firecracker GitHub issues, Geneve/eBPF overlay production reports, and RFC 4890/8200 — **every item below maps to a concrete bug or fix in `vx-ipv6`**.

## 1. Silent Packet Black Holes Over Geneve (MTU 1450 + No Transit Fragmentation)
- **Real problem:** Unlike IPv4, IPv6 **forbids intermediate routers from fragmenting packets** (RFC 8200). Over a 1500-byte underlay with Geneve UDP/6082 encapsulation (~50 bytes overhead), inner packets > 1450 bytes silently drop unless:
  1. Router Advertisements explicitly advertise **Option 5 MTU = `1450`**,
  2. TCP SYNs are **MSS-clamped** to `MTU - 40 (IPv6) - 20 (TCP) = 1390`, and
  3. **ICMPv6 Type 2 (`Packet Too Big`)** is **never** dropped by eBPF/egress filters.
- **How `vx-ipv6` handles it:**
  - RA Option 5 fixed at `VIRTAX_IPV6_MTU = 1450` (`crates/vx-ipv6-core/src/ndp.rs`).
  - Added `IPV6_TCP_MSS_CLAMP = 1390` helper (`clamp_ipv6_tcp_mss`) for TC eBPF SYN/SYN-ACK rewriting.
  - Added explicit `ICMPV6_PACKET_TOO_BIG` (type `2`) pass-through in `crates/vx-ipv6-core/src/packet.rs` and `patches/worker/ebpf/src/ndp.rs` so PMTUD never silently breaks even under strict egress rules.

## 2. Duplicate Address Detection (DAD) Failures on Cloned / Forked MicroVMs
- **Real problem (Firecracker issue tracker):** MicroVMs cloned from the same snapshot inherit identical MACs and link-local IPv6 addresses, triggering `"IPv6 duplicate address detected"` and stalling guest networking — and strict tap anti-spoofing rules accidentally drop legitimate RFC 4862 DAD probes sent from source `::`.
- **How `vx-ipv6` handles it:**
  - Anti-spoof permits source `::` **strictly** for ICMPv6 NS (135) / RS (133) (`crates/vx-ipv6-core/src/packet.rs`).
  - Deterministic post-fork MAC derivation (`deterministic_mac(network_index, machine_index)`) ensures every forked VM gets a distinct EUI-64 `/128` ULA and `fe80::` link-local when Virtax's `after-start-from-point` hook reconfigures net devices.

## 3. Egress Allowlists Accidentally Leaving IPv6 Wide Open or Breaking ICMPv6
- **Real problem (reported live in `#virtax-hackathon` by `branchbox` + RFC 4890):**
  - First-match allowlists without a trailing `deny ::/0` catch-all silently allow unmatched outbound traffic.
  - Conversely, blanket `deny` rules that block ICMPv6 Type 2 (`Packet Too Big`) or NDP (133–136) kill connectivity even on explicitly allowed TCP ports.
- **How `vx-ipv6` handles it:**
  - `EgressVerdict::Unset` and `None` fail closed.
  - `/workspace` → `Egress Rules` warns loudly whenever `verdict = rules` lacks a trailing `DENY ::/0 any 0-65535`.
  - Tap pipeline handles NDP (135/133) inline and passes PMTUD (Type 2) cleanly.

## 4. MicroVM Metadata / Host Services Hardcoded to IPv4
- **Real problem (Firecracker MMDS IPv6 proposal):** Even when guests support IPv6, metadata/host services hardcoded to `169.254.169.254` break IPv6-only guests.
- **How `vx-ipv6` handles it:** `fe80::1` serves as the fixed link-local gateway (DNS port 53 only, matching Virtax node-guard rules) while registered host services pass on any port via `is_host_service`.
