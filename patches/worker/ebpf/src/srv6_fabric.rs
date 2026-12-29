// SPDX-License-Identifier: GPL-2.0-only
// Matches upstream boxd-sh/virtax REUSE.toml for worker/ebpf/**.
//! SRv6 multi-path fabric eBPF classifier helper (`MOST_WAYS = 8` flow-sticky ECMP + SRH guard).
//! Mirrors `boxd-sh/virtax/worker/ebpf/src/fabric.rs:34-40` for IPv6/SRv6 underlays
//! carrying RFC 8754 Segment Routing Headers (`Routing Type 4`, `segments_left <= last_entry`).
//!
//! Pure helpers compile standalone (`rustc --crate-type lib`) on any platform.
//! Under `target_arch = "bpf"`, exposes `VX_SRV6_WAYS`, `VX_SRV6_STATS`, and `handle_srv6()`
//! wired into `#[classifier] pub fn at_the_srv6_fabric(ctx: TcContext) -> i32`.

#![allow(dead_code)]

pub const MOST_WAYS: usize = 8;
pub const IPV6_ETHERTYPE: [u8; 2] = [0x86, 0xdd];
pub const NEXT_ROUTING: u8 = 43;
pub const SRH_ROUTING_TYPE: u8 = 4;
pub const MAX_SRH_SIDS: u8 = 4;

/// Verifier-safe SRv6 `Ways6` table matching `fabric/maps/src/lib.rs` (`MOST_WAYS = 8`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Way6 {
    pub spine_sid: [u8; 16],
    pub egress_sid: [u8; 16],
    pub router: [u8; 6],
    pub active: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ways6 {
    pub count: u32,
    pub ways: [Way6; MOST_WAYS],
}

/// Exact flow-sticky index selection from `worker/ebpf/src/fabric.rs:34-40`:
/// `((u64::from(hash) * u64::from(count)) >> 32) as usize`, bounded by `MOST_WAYS - 1`
/// through `core::hint::black_box` so older Linux BPF verifiers retain the upper bound.
#[inline(always)]
pub fn pick_way_index(flow_hash: u32, count: u32) -> Option<usize> {
    let bounded = if count > MOST_WAYS as u32 {
        MOST_WAYS as u32
    } else {
        count
    };
    if bounded == 0 {
        return None;
    }
    let idx = ((u64::from(flow_hash) * u64::from(bounded)) >> 32) as usize;
    Some(core::hint::black_box(idx) & (MOST_WAYS - 1))
}

/// Selects the index of the first active SRv6 multi-path way starting at the flow's hashed slot.
/// Bounded loop (`MOST_WAYS = 8`) for Linux BPF verifier acceptance.
#[inline(always)]
pub fn select_active_way_index(flow_hash: u32, table: &Ways6) -> Option<usize> {
    let start = pick_way_index(flow_hash, table.count)?;
    let count = if table.count > MOST_WAYS as u32 {
        MOST_WAYS
    } else {
        table.count as usize
    };
    let mut step = 0usize;
    while step < MOST_WAYS {
        if step >= count {
            break;
        }
        let mut idx = start + step;
        if idx >= count {
            idx -= count;
        }
        idx &= MOST_WAYS - 1;
        if table.ways[idx].active == 1 {
            return Some(idx);
        }
        step += 1;
    }
    None
}

/// Selects the first active SRv6 multi-path way starting at the flow's hashed slot.
#[inline(always)]
pub fn select_active_way(flow_hash: u32, table: &Ways6) -> Option<Way6> {
    let idx = select_active_way_index(flow_hash, table)?;
    Some(table.ways[idx & (MOST_WAYS - 1)])
}

/// Validates an RFC 8754 SRH fixed header (8 bytes) at the SR domain boundary.
/// Returns `true` only when `routing_type == 4`, `hdr_ext_len` is even and bounded to
/// `MAX_SRH_SIDS`, and `segments_left <= last_entry`. Callers must validate `srh8[0]`
/// (`next_header`) separately against the expected inner protocol.
#[inline(always)]
pub fn is_valid_srh_header(srh8: &[u8; 8]) -> bool {
    let hdr_ext_len = srh8[1];
    let routing_type = srh8[2];
    let segments_left = srh8[3];
    let last_entry = srh8[4];
    if routing_type != SRH_ROUTING_TYPE || hdr_ext_len == 0 || (hdr_ext_len & 1) != 0 {
        return false;
    }
    let seg_count = hdr_ext_len / 2;
    if seg_count > MAX_SRH_SIDS {
        return false;
    }
    last_entry.checked_add(1) == Some(seg_count) && segments_left <= last_entry
}

/// Mixes a 20-bit IPv6 flow label into a well-distributed 32-bit hash for flow-sticky ECMP
/// (Knuth multiplicative constant `0x9e37_79b1`), matching `choose_way_index` expectations.
#[inline(always)]
pub const fn mix_flow_label(flow_label: u32) -> u32 {
    flow_label.wrapping_mul(0x9e37_79b1)
}

// Stat slot indices in `VX_SRV6_STATS`.
pub const STAT_WAY_BASE: u32 = 0; // 0..8: per-way selected hit counts
pub const STAT_BYPASS: u32 = 8; // non-IPv6 or non-SRH fast pass-through (TCX_NEXT)
pub const STAT_ACCEPT: u32 = 9; // valid SRH accepted & way selected (TC_ACT_OK)
pub const STAT_DROP_BAD_SRH: u32 = 10; // invalid/malformed SRH (incl. last_entry=255)
pub const STAT_DROP_NO_WAY: u32 = 11; // no active path in VX_SRV6_WAYS
pub const STAT_DROP_SHORT: u32 = 12; // truncated IPv6 or SRH header
pub const STAT_LAST_WAY: u32 = 13; // last selected way index (0..7)

#[cfg(target_arch = "bpf")]
mod bpf_prog {
    use super::{
        IPV6_ETHERTYPE, MOST_WAYS, NEXT_ROUTING, STAT_ACCEPT, STAT_BYPASS, STAT_DROP_BAD_SRH,
        STAT_DROP_NO_WAY, STAT_DROP_SHORT, STAT_LAST_WAY, Ways6, is_valid_srh_header,
        mix_flow_label, select_active_way_index,
    };
    use aya_ebpf::EbpfContext;
    use aya_ebpf::bindings::{__sk_buff, TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC};
    use aya_ebpf::helpers::bpf_get_hash_recalc;
    use aya_ebpf::macros::map;
    use aya_ebpf::maps::{Array, PerCpuArray};
    use aya_ebpf::programs::TcContext;

    #[map(name = "VX_SRV6_WAYS")]
    static VX_SRV6_WAYS: Array<Ways6> = Array::with_max_entries(1, 0);

    // Per-CPU counters so multi-core workers never race on `wrapping_add`.
    #[map(name = "VX_SRV6_STATS")]
    static VX_SRV6_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(16, 0);

    #[inline(always)]
    fn bump(slot: u32) {
        if let Some(counter) = VX_SRV6_STATS.get_ptr_mut(slot) {
            // SAFETY: PerCpuArray slot is private to the executing CPU.
            unsafe { *counter = (*counter).wrapping_add(1) };
        }
    }

    #[inline(always)]
    fn set_stat(slot: u32, val: u64) {
        if let Some(counter) = VX_SRV6_STATS.get_ptr_mut(slot) {
            // SAFETY: PerCpuArray slot is private to the executing CPU.
            unsafe { *counter = val };
        }
    }

    /// Real called TCX classifier entry point wired from `at_the_srv6_fabric` in `main.rs`.
    /// Validates RFC 8754 SRH headers and runs flow-sticky `MOST_WAYS = 8` ECMP selection
    /// with active failover across `VX_SRV6_WAYS`.
    #[inline(always)]
    pub fn handle_srv6(ctx: &TcContext) -> i32 {
        let ethertype: [u8; 2] = match ctx.load::<[u8; 2]>(12) {
            Ok(e) => e,
            Err(_) => {
                bump(STAT_DROP_SHORT);
                return TC_ACT_SHOT;
            }
        };
        if ethertype != IPV6_ETHERTYPE {
            bump(STAT_BYPASS);
            return TC_ACT_UNSPEC;
        }
        let ip6_head: [u8; 8] = match ctx.load::<[u8; 8]>(14) {
            Ok(h) => h,
            Err(_) => {
                bump(STAT_DROP_SHORT);
                return TC_ACT_SHOT;
            }
        };
        if ip6_head[6] != NEXT_ROUTING {
            bump(STAT_BYPASS);
            return TC_ACT_UNSPEC;
        }
        let srh8: [u8; 8] = match ctx.load::<[u8; 8]>(54) {
            Ok(s) => s,
            Err(_) => {
                bump(STAT_DROP_SHORT);
                return TC_ACT_SHOT;
            }
        };
        if !is_valid_srh_header(&srh8) {
            bump(STAT_DROP_BAD_SRH);
            return TC_ACT_SHOT;
        }
        // Check full SRH length fits inside packet (54 + 8 + seg_count * 16).
        let seg_bytes = (srh8[1] as usize) * 8;
        let min_len = 54 + 8 + seg_bytes;
        if ctx.len() < min_len as u32 {
            bump(STAT_DROP_SHORT);
            return TC_ACT_SHOT;
        }

        let Some(table) = VX_SRV6_WAYS.get(0) else {
            bump(STAT_DROP_NO_WAY);
            return TC_ACT_SHOT;
        };
        // Prefer the 20-bit IPv6 flow label when non-zero; fall back to skb hash.
        let flow_label =
            (u32::from(ip6_head[1] & 0x0f) << 16) | (u32::from(ip6_head[2]) << 8) | u32::from(ip6_head[3]);
        let flow_hash = if flow_label != 0 {
            mix_flow_label(flow_label)
        } else {
            // SAFETY: ctx points to the program's own __sk_buff.
            unsafe { bpf_get_hash_recalc(ctx.as_ptr().cast::<__sk_buff>()) }
        };

        match select_active_way_index(flow_hash, table) {
            Some(idx) => {
                let bounded = (idx & (MOST_WAYS - 1)) as u32;
                bump(bounded);
                bump(STAT_ACCEPT);
                set_stat(STAT_LAST_WAY, u64::from(bounded));
                TC_ACT_OK
            }
            None => {
                bump(STAT_DROP_NO_WAY);
                TC_ACT_SHOT
            }
        }
    }
}

#[cfg(target_arch = "bpf")]
pub use bpf_prog::handle_srv6;
