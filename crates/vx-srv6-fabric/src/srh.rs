// SPDX-License-Identifier: Apache-2.0
//! RFC 8754 IPv6 Segment Routing Header (SRH, Routing Type 4) binary codec & MTU/MSS budget.

pub const IPV6_NEXT_ROUTING: u8 = 43;
pub const IPV6_NEXT_IPV6: u8 = 41;
pub const IPV6_NEXT_IPV4: u8 = 4;
pub const SRH_ROUTING_TYPE: u8 = 4;
pub const MAX_SRH_SIDS: usize = 4;

/// Inner MTU and IPv6 TCP MSS budget for an SRv6 H.Encaps packet over a given underlay MTU.
/// Outer IPv6 header = 40 B; SRH fixed header = 8 B; each 128-bit SID = 16 B.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Srv6MtuBudget {
    pub underlay_mtu: u16,
    pub sid_count: usize,
    pub overhead_bytes: u16,
    pub inner_mtu: u16,
    pub inner_ipv6_tcp_mss: u16,
}

pub const fn mtu_budget(underlay_mtu: u16, sid_count: usize) -> Option<Srv6MtuBudget> {
    if sid_count == 0 || sid_count > MAX_SRH_SIDS {
        return None;
    }
    let overhead = 40u16 + 8u16 + (sid_count as u16) * 16u16;
    if underlay_mtu <= overhead + 60 {
        return None;
    }
    let inner_mtu = underlay_mtu - overhead;
    if inner_mtu < 1280 {
        return None;
    }
    Some(Srv6MtuBudget {
        underlay_mtu,
        sid_count,
        overhead_bytes: overhead,
        inner_mtu,
        inner_ipv6_tcp_mss: inner_mtu - 40 - 20,
    })
}

/// Decoded RFC 8754 SRH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Srh {
    pub next_header: u8,
    pub segments_left: u8,
    pub last_entry: u8,
    pub flags: u8,
    pub tag: u16,
    /// Wire order: `segments[0]` is the final egress SID; `segments[last_entry]` is the first hop.
    pub segments: Vec<[u8; 16]>,
}

/// Encodes an RFC 8754 SRH given `hops` in **forwarding order** (first hop -> final egress SID).
/// Automatically reverses them into wire order (`segments[0] = final egress`, `last_entry = n-1`).
pub fn encode_srh(next_header: u8, hops_forwarding_order: &[[u8; 16]], tag: u16) -> Option<Vec<u8>> {
    let n = hops_forwarding_order.len();
    if n == 0 || n > MAX_SRH_SIDS {
        return None;
    }
    let hdr_ext_len = (n * 2) as u8; // in 8-byte units, excluding first 8 bytes
    let last_entry = (n - 1) as u8;
    let mut out = Vec::with_capacity(8 + n * 16);
    out.push(next_header);
    out.push(hdr_ext_len);
    out.push(SRH_ROUTING_TYPE);
    out.push(last_entry); // segments_left starts at last_entry (RFC 8754 §4.1)
    out.push(last_entry);
    out.push(0); // flags
    out.extend_from_slice(&tag.to_be_bytes());
    for sid in hops_forwarding_order.iter().rev() {
        out.extend_from_slice(sid);
    }
    Some(out)
}

/// Decodes and validates an RFC 8754 SRH from raw bytes.
pub fn decode_srh(bytes: &[u8]) -> Option<Srh> {
    if bytes.len() < 24 {
        return None;
    }
    let next_header = bytes[0];
    let hdr_ext_len = bytes[1];
    let routing_type = bytes[2];
    let segments_left = bytes[3];
    let last_entry = bytes[4];
    let flags = bytes[5];
    let tag = u16::from_be_bytes([bytes[6], bytes[7]]);

    if routing_type != SRH_ROUTING_TYPE || hdr_ext_len == 0 || (hdr_ext_len % 2) != 0 {
        return None;
    }
    let seg_count = (hdr_ext_len / 2) as usize;
    if seg_count > MAX_SRH_SIDS || (last_entry as usize) + 1 != seg_count || segments_left > last_entry {
        return None;
    }
    let total_len = 8 + seg_count * 16;
    if bytes.len() < total_len {
        return None;
    }
    let mut segments = Vec::with_capacity(seg_count);
    for i in 0..seg_count {
        let mut s = [0u8; 16];
        s.copy_from_slice(&bytes[8 + i * 16..8 + (i + 1) * 16]);
        segments.push(s);
    }
    Some(Srh {
        next_header,
        segments_left,
        last_entry,
        flags,
        tag,
        segments,
    })
}
