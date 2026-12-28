// SPDX-License-Identifier: GPL-2.0-only
// Matches upstream boxd-sh/virtax REUSE.toml for worker/ebpf/**.
//! Standalone SRv6 multi-path fabric helper (`MOST_WAYS = 8` flow-sticky ECMP + SRH guard).
//! Mirrors `boxd-sh/virtax/worker/ebpf/src/fabric.rs:34-40` for IPv6/SRv6 underlays
//! carrying RFC 8754 Segment Routing Headers (`Routing Type 4`, `segments_left > 0`).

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

/// Selects the first active SRv6 multi-path way starting at the flow's hashed slot.
/// Bounded loop (`MOST_WAYS = 8`) for Linux BPF verifier acceptance.
#[inline(always)]
pub fn select_active_way(flow_hash: u32, table: &Ways6) -> Option<Way6> {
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
        let way = table.ways[idx];
        if way.active == 1 {
            return Some(way);
        }
        step += 1;
    }
    None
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
