# Virtax IPv6 Integration Map (`boxd-sh/virtax`)

Every file in `patches/` maps directly onto an actual IPv4-only module inspected in `boxd-sh/virtax` `main` (v0.1.23, source commit `91f574d`):

| Upstream Virtax File | Current IPv4-Only Limit | `vx-ipv6` Patch / Counterpart |
| --- | --- | --- |
| `worker/ebpf/src/main.rs` | `at_the_machine` drops non-ARP/IPv4 via `Reason::NotIpv4` and uses `464/512` stack bytes | `patches/virtax-worker-ebpf-ipv6.patch` + `patches/worker/ebpf/src/ndp_aya.rs` — companion `#[classifier] pub fn at_the_ipv6_machine` (**accepted by live Linux `6.18.0-boxd6` kernel BPF verifier AND live-attached at `TCX ingress Order::First` on a real Virtax microVM tap**; see [`docs/LIVE_EBPF_PROOF.md`](../docs/LIVE_EBPF_PROOF.md)) |
| `worker/network/src/network.rs` | Attaches only `at_the_machine` (`Order::Last`) per tap | `patches/virtax-worker-network-ipv6.patch` — reference patch attaching `Program::AtTheIpv6Machine` at `Order::First` ahead of `at_the_tap(scope)` *(reference integration diff — live proof attached via `aya` loader sharing `/sys/fs/bpf/virtax-net` pinned maps; `/usr/local/bin/virtax-worker` binary itself was not replaced)* |
| `worker/ebpf/src/arp.rs` | Answers only IPv4 ARP (`0x0806`) with gateway MAC | `patches/worker/ebpf/src/ndp.rs` — inline ICMPv6 NS/NA + RS/RA responder (`ff02::2`, solicited-node `ff02::1:ffXX:XXXX`, DAD `::` allowed) |
| `worker/ebpf/src/dhcp.rs` | Answers only DHCPv4 (UDP 67/68) | `crates/vx-ipv6-core/src/ndp.rs` — SLAAC Router Advertisement (`A=1, L=0`, MTU `1450`, RDNSS `fe80::1`) |
| `worker/ebpf/src/egress.rs` | `within(Address, Block)` checks 32-bit `[u8; 4]` masks only | `patches/worker/ebpf/src/ipv6_egress.rs` — 128-bit `[u8; 16]` `within6` & `first_match6` preserving `MOST_RULES = 32` |
| `worker/ebpf/src/maps.rs` | `VIRTAX_NETS` keyed by 4-byte IPv4 `Address` | Widen/companion `VIRTAX_NETS6` & `VIRTAX_EGRESS6` keyed by `[u8; 16]` |
| `control/bin/src/network.rs` | `block_of` parses `std::net::Ipv4Addr` only | `patches/control/network_v6.rs` — `block_of_v6` (`u128`) & `within_addresses_v6` |
| `machine/proto/virtax/machine/machine.proto` | No IPv6 CIDR/address/AAAA fields | `patches/proto/ipv6_extension.proto` — additive `NetworkV6`, `NetV6`, `EgressRuleV6`, `AaaaRecord` |

## Upstream Compatibility Rules Kept
1. **No bridge:** Keeps Virtax's routed-tap design (`L=0` on SLAAC RA Prefix Information option).
2. **MTU `1450`:** Fits inside 1500-byte underlay minus 50-byte Geneve UDP/6082 outer header while exceeding RFC 8200's 1280-byte minimum.
3. **Fail-closed egress:** `EgressVerdict::Unset` and `None` drop outbound packets before rules are installed; allowlists still require a trailing `deny ::/0`.
4. **Node guard parity:** Link-local `fe80::1` allows only DNS port 53; machine-initiated flows to cluster nodes are dropped.
5. **Real gateway MAC:** Uses `gateway_mac(config, own)` falling back to `hardware([own[0], own[1], own[2], 1])` (`02:00:0a:40:00:01`) when `config.gateway` is zeroed so host NICs accept guest IPv6 frames instead of dropping them as `PACKET_OTHERHOST`.
