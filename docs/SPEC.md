# vx-ipv6 Technical Specification

## Scope
`vx-ipv6` implements end-to-end dual-stack IPv6 addressing, Neighbor Discovery (RFC 4861), SLAAC Router Advertisements (RFC 4862 / RFC 8106 RDNSS), 128-bit eBPF egress rule evaluation, and deterministic tap decision tracing aligned with `boxd-sh/virtax` `v0.1.23` (`worker/ebpf`, `control/bin/src/network.rs`, `machine/proto`).

This directly targets **Virtax Roadmap Item `01 Easier to self-host -> IPv6 for machines`** — verified unclaimed (0 of 104 active Dec 2026 Virtax hackathon repositories).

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
- **Tested on Windows host (local CI):** Rust `vx-ipv6-core` unit tests, `vx-ipv6` CLI, TypeScript mirror tests, Next.js production build, and live Chrome E2E verification across `/`, `/pitch`, and `/workspace`.
- **Requires Linux x86-64/arm64 KVM host (kernel ≥ 6.17):** Attaching `worker/ebpf` TC programs to real Linux tap devices, booting dual-stack microVMs under `virtax-worker`, and running `curl -6` across live Geneve UDP/6082. See `.github/workflows/verify-kvm.yml`.
