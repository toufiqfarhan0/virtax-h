# Licensing (`vx-ipv6` & Upstream `boxd-sh/virtax` Patches)

`vx-ipv6` is dual-context: original standalone code built for the Virtax Holiday Hackathon sits alongside small upstream patch modules/diffs targeting `boxd-sh/virtax` `v0.1.26` (`e16fa1628`, `REUSE.toml`).

| Paths | License | Basis |
| --- | --- | --- |
| `crates/`, `web/`, `tests/`, `scripts/`, `docs/`, `assets/`, `patches/proto/ipv6_extension.proto` | **`Apache-2.0`** ([`LICENSE`](LICENSE)) | Original net-new hackathon code (`Copyright 2026 toufiqfarhan0`). Includes `vx-ipv6-core`, `vx-ipv6-cli`, `vx-srv6-fabric`, `scripts/vx-ipv6-ctl.py`, `scripts/install-worker-ipv6.sh`, `tests/bpf_test_run/`, `tests/bpf_srv6_test_run/`, `tests/live/verify_prod_worker_e2e.sh`, and `tests/live/verify_srv6_multipath.sh`. Matches upstream Virtax Edge license (`machine/**` is `Apache-2.0`). |
| `patches/worker/ebpf/src/{ndp,ndp_aya,ipv6_egress,srv6_fabric}.rs`, `patches/virtax-worker-ebpf-ipv6.patch` | **`GPL-2.0-only`** | Matches upstream `boxd-sh/virtax` `REUSE.toml` for `worker/ebpf/**` (required for Linux kernel eBPF programs). |
| `patches/control/network_v6.rs`, `patches/virtax-worker-network-ipv6.patch`, `patches/virtax-fabric-srv6.patch` | **`PolyForm-Noncommercial-1.0.0 AND LicenseRef-Virtax-Small-Company-Exception`** | Matches upstream `boxd-sh/virtax` `REUSE.toml` Core license because unified diffs include context lines from `worker/network/src/network.rs` and `fabric/src/**`. |

## Notice for Reuse
- **Building/running `vx-ipv6` standalone** (`crates/`, `web/`, `tests/`, `scripts/`): governed solely by `Apache-2.0`.
- **Applying `patches/` inside a `boxd-sh/virtax` tree or fork:** each patch file stays under the exact upstream license declared in `boxd-sh/virtax/REUSE.toml` (`v0.1.26`). No `boxd-sh/virtax` source files are vendored in this repository — only small unified diffs and new companion modules.
- **Upstream reference:** `https://github.com/boxd-sh/virtax/blob/v0.1.26/LICENSE` and `https://github.com/boxd-sh/virtax/blob/v0.1.26/REUSE.toml`.
