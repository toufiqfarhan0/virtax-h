# Virtax IPv6 Integration Map (`boxd-sh/virtax` `v0.1.25`)

Every file in `patches/` maps directly onto an actual IPv4-only module inspected in `boxd-sh/virtax` **`v0.1.25` (`b04059eb6`)** — where `worker/network/tests/programs.rs:811` still asserts `fn ipv6_is_dropped()`. Live microVM captures in `docs/LIVE_PROOF.md` and `docs/LIVE_EBPF_PROOF.md` were recorded on `v0.1.23` (`517bf4dd52412aa4`, source `91f574d`); `virtax-worker-ebpf` was then re-compiled and **kernel-BPF-verifier-accepted** against **`v0.1.25`** (`b04059eb6`) on `6.18.0-boxd6`.

| Upstream Virtax File | Current IPv4-Only Limit | `vx-ipv6` Patch / Counterpart | License |
| --- | --- | --- | --- |
| `worker/ebpf/src/main.rs` | Identical in `v0.1.23` & `v0.1.25`; `at_the_machine` drops non-ARP/IPv4 (`Reason::NotIpv4`) and uses `464/512` stack bytes | `patches/virtax-worker-ebpf-ipv6.patch` + `patches/worker/ebpf/src/ndp_aya.rs` — companion `#[classifier] pub fn at_the_ipv6_machine` (accepted by `6.18.0-boxd6` verifier on **both** `91f574d` & `v0.1.25`, and live-attached on `0.1.23` tap) | `GPL-2.0-only` |
| `worker/network/src/network.rs` | Attaches only `at_the_tap(scope)` (`Order::Last`) per tap (line `1082` in `v0.1.25`, shifted from `988` in `91f574d`) | `patches/virtax-worker-network-ipv6.patch` — rebased to **`v0.1.25` (`b04059eb6`)**, attaching `Program::AtTheIpv6Machine` at `Order::First` *(reference diff — `/usr/local/bin/virtax-worker` binary not replaced)* | `PolyForm-Noncommercial-1.0.0 AND LicenseRef-Virtax-Small-Company-Exception` |
| `worker/ebpf/src/arp.rs` | Answers only IPv4 ARP (`0x0806`) with gateway MAC | `patches/worker/ebpf/src/ndp.rs` — inline ICMPv6 NS/NA + RS/RA responder (`ff02::2`, solicited-node `ff02::1:ffXX:XXXX`, DAD `::` allowed) | `GPL-2.0-only` |
| `worker/ebpf/src/dhcp.rs` | Answers only DHCPv4 (UDP 67/68) | `crates/vx-ipv6-core/src/ndp.rs` — SLAAC Router Advertisement (`A=1, L=0`, MTU `1450`, RDNSS `fe80::1`) | `Apache-2.0` |
| `worker/ebpf/src/egress.rs` | `within(Address, Block)` checks 32-bit `[u8; 4]` masks only | `patches/worker/ebpf/src/ipv6_egress.rs` — 128-bit `[u8; 16]` `within6` & `first_match6` preserving `MOST_RULES = 32` | `GPL-2.0-only` |
| `worker/ebpf/src/maps.rs` | `VIRTAX_NETS` keyed by 4-byte IPv4 `Address` | Widen/companion `VIRTAX_NETS6` & `VIRTAX_EGRESS6` keyed by `[u8; 16]` | `GPL-2.0-only` |
| `control/bin/src/network.rs` | `block_of` parses `std::net::Ipv4Addr` only | `patches/control/network_v6.rs` — `block_of_v6` (`u128`) & `within_addresses_v6` | `PolyForm-Noncommercial-1.0.0 AND LicenseRef-Virtax-Small-Company-Exception` |
| `machine/proto/virtax/machine/machine.proto` | No IPv6 CIDR/address/AAAA fields | `patches/proto/ipv6_extension.proto` — additive `NetworkV6`, `NetV6`, `EgressRuleV6`, `AaaaRecord` | `Apache-2.0` |
| `fabric/src/{codec,codec/read,wire}.rs` | EVPN speaker carries IPv4/VXLAN routes (`MOST_WAYS = 8`) with no RFC 9252 Prefix-SID (Attr 40) | `patches/virtax-fabric-srv6.patch` (**202/202 `virtax-fabric` tests**, loopback TCP `UPDATE` verified) + `crates/vx-srv6-fabric/` (`End.DT46=20`, `End.DT6=18`, `End.DT4=19`, `End.X=5`, 2-SID `1420 B` / `1360 B` MSS) | `PolyForm-Noncommercial-1.0.0 AND LicenseRef-Virtax-Small-Company-Exception` (patch) / `Apache-2.0` (crate) |
| `worker/ebpf/src/fabric.rs:34-40` | IPv4 ECMP `pick_way` without SRv6 `Ways6` / SRH Type 4 guard | `patches/worker/ebpf/src/srv6_fabric.rs` — wired `#[classifier] pub fn at_the_srv6_fabric` (`bpfel-unknown-none` **`1.68s`**, 0 warnings, **`13/13` Linux `BPF_PROG_TEST_RUN`**) | `GPL-2.0-only` |

## Upstream Compatibility Rules Kept
1. **No bridge:** Keeps Virtax's routed-tap design (`L=0` on SLAAC RA Prefix Information option).
2. **MTU `1450`:** Fits inside 1500-byte underlay minus 50-byte Geneve UDP/6082 outer header while exceeding RFC 8200's 1280-byte minimum.
3. **Fail-closed egress:** `EgressVerdict::Unset` and `None` drop outbound packets before rules are installed; allowlists still require a trailing `deny ::/0`.
4. **Node guard parity:** Link-local `fe80::1` allows only DNS port 53; machine-initiated flows to cluster nodes are dropped.
5. **Real gateway MAC:** Uses `gateway_mac(config, own)` falling back to `hardware([own[0], own[1], own[2], 1])` (`02:00:0a:40:00:01`) when `config.gateway` is zeroed so host NICs accept guest IPv6 frames instead of dropping them as `PACKET_OTHERHOST`.
6. **SRv6 `End.DT46` default + `End.DT6`/`End.DX4` fallback:** Standardizes on `End.DT46` (1× SID, 1× RFC 9252 Route Type 5 per VNI). Because `CONFIG_NET_VRF` is absent on `6.18.0-boxd6`, our live active-active 2-spine lab ran `End.DT6 table 254` + `End.DX4 nh4` (`40/40` IPv6 + `40/40` IPv4, `1420 B` MTU → **`1360 B` MSS**). See [`docs/SRV6_FABRIC_PROOF.md`](../docs/SRV6_FABRIC_PROOF.md).

*See [`LICENSING.md`](../LICENSING.md) for full SPDX separation matching `boxd-sh/virtax/REUSE.toml`.*
