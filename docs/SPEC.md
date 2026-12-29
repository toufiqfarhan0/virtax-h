# vx-ipv6 Technical Specification

## Scope
`vx-ipv6` implements end-to-end dual-stack IPv6 addressing, Neighbor Discovery (RFC 4861), SLAAC Router Advertisements (RFC 4862 / RFC 8106 RDNSS), 128-bit eBPF egress rule evaluation, and deterministic tap decision tracing aligned with `boxd-sh/virtax` **`v0.1.26` (`e16fa1628`)** (`worker/ebpf`, `worker/network`, `fabric/`, `control/bin/src/network.rs`, `machine/proto`).

This directly targets **Virtax Roadmap Item `01 Easier to self-host -> IPv6 for machines`**.

## Design Invariants
1. **RFC 4193 ULA Prefix Derivation:** `/48` cluster prefix (`fdXX:XXXX:XXXX::/48`) derived deterministically from cluster seed via FNV-1a 64-bit, carved into `/64` per-network prefixes (`network_index: u16`).
2. **Deterministic MAC & Modified EUI-64 (RFC 4291):** Locally administered unicast MAC `02:76:..` yields matching `fe80::...` link-local and `fd...::...` ULA `/128` interface IDs.
3. **Solicited-Node Multicast (RFC 4291 / RFC 2464):** Maps target `/128` to `ff02::1:ffXX:XXXX` and `33:33:ff:XX:XX:XX`.
4. **ICMPv6 Pseudo-Header Checksum (RFC 4443 / RFC 8200):** Verified to fold to `0x0000` for generated NA (32 bytes) and RA (88 bytes) frames.
5. **Geneve-Safe MTU:** Advertised RA Option 5 MTU = `1450` (1500 underlay − 50 Geneve UDP/6082 ≥ 1280 IPv6 minimum).
6. **eBPF Tap Check Order Parity:** Matches `docs.virtax.dev/internals/machine-network`:
   - Anti-spoof (permitting `::` strictly for RFC 4862 DAD NS / RS)
   - Inline NDP/SLAAC responder (NS → NA, RS → RA)
   - Multicast guard (`ff00::/8`)
   - Gateway guard (`fe80::1` port 53 DNS only)
   - Same-network peer redirect (local tap vs. Geneve UDP/6082)
   - Host service pass-through
   - Cluster node guard
   - 128-bit egress first-match evaluator (`MAX_RULES = 32`, fail-closed when unset)

## Architecture Diagram

```mermaid
flowchart LR
    Guest["OCI microVM (eth0, MTU 1450)"] -->|"NS / RS / IPv6"| Tap["worker/ebpf TC"]
    Tap --> AntiSpoof["Anti-Spoof (DAD ::)"]
    AntiSpoof --> NDP["Inline NDP / SLAAC"]
    NDP --> PMTUD["PMTUD Type 2 + MSS 1390"]
    PMTUD --> Egress["128-bit Egress (MAX_RULES=32)"]
```

## Explicit Verification Boundary (Honesty)
- **Tested on Windows host (local CI):** Rust `vx-ipv6-core` + `vx-srv6-fabric` unit tests (`18/18`), `vx-ipv6` CLI, TypeScript mirror tests (`7/7`), Python RFC wire verifier, Next.js production build (`9/9` routes), and live Chrome E2E verification across `/`, `/architecture`, `/proofs`, `/workspace`, `/pitch`, and `/api/health`.
- **Verified live on Linux `6.18.0-boxd6` (boxd `fra`, `virtax-ipv6`):** Real swapped `v0.1.26` `virtax-control` (`ctl-0`) + `virtax-worker` (`worker-0`), hardened 7-step native `vx` CLI E2E (`PROD_WORKER_E2E_ALL_CHECKS_PASSED`), `41/41` kernel `BPF_PROG_TEST_RUN` (`28/28` IPv6 + `13/13` SRv6 `PerCpuArray`), `208` `virtax-fabric` tests + live external FRR `bgpd 8.4.4` peering (`[::1]:1790`), 6-netns SRv6 ECMP (`End.DT6` + `End.DX4`), and cross-VM Geneve UDP/`6082` (`133,210 B` `curl -6`, `mss 1390`). See [`docs/PROD_WORKER_PROOF.md`](PROD_WORKER_PROOF.md) and [`docs/SRV6_FABRIC_PROOF.md`](SRV6_FABRIC_PROOF.md).
- **Still standalone / out of scope:** `ingress-0` remains stock `0.1.23` (holding cluster rules at `12`); `modprobe vrf` is absent on `6.18.0-boxd6` (no live `End.DT46`); `patches/control/network_v6.rs` & `patches/proto/ipv6_extension.proto` are not yet wired into `virtax-control` Raft consensus or `AAAA` DNS; `/workspace` runs the deterministic local TS mirror of `vx-ipv6-core`.
