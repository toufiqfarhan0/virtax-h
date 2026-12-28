// SPDX-License-Identifier: Apache-2.0
//! Flow-sticky `MOST_WAYS = 8` ECMP selector mirroring `boxd-sh/virtax/worker/ebpf/src/fabric.rs`.

pub const MOST_WAYS: usize = 8;

/// Mirrors `worker/network/maps` -> `fabric/maps` widened for SRv6 multi-path segments.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Way6 {
    pub spine_sid: [u8; 16],
    pub egress_sid: [u8; 16],
    pub router: [u8; 6],
    pub active: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Ways6 {
    pub count: u32,
    pub ways: [Way6; MOST_WAYS],
}

/// Exact flow-sticky index selection from `worker/ebpf/src/fabric.rs:34-40`:
/// `((u64::from(hash) * u64::from(count)) >> 32) as usize`, bounded by `MOST_WAYS - 1`.
#[inline]
pub fn choose_way_index(flow_hash: u32, count: u32) -> Option<usize> {
    let bounded = count.min(MOST_WAYS as u32);
    if bounded == 0 {
        return None;
    }
    let idx = ((u64::from(flow_hash) * u64::from(bounded)) >> 32) as usize;
    Some(idx & (MOST_WAYS - 1))
}

/// Selects an active SRv6 path, failing over cleanly to the next active way if the primary died.
pub fn select_active_way(flow_hash: u32, table: &Ways6) -> Option<Way6> {
    let count = table.count.min(MOST_WAYS as u32);
    let start = choose_way_index(flow_hash, count)?;
    for offset in 0..count as usize {
        let candidate = table.ways[(start + offset) % (count as usize)];
        if candidate.active == 1 {
            return Some(candidate);
        }
    }
    None
}
