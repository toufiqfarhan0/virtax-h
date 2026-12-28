// SPDX-License-Identifier: Apache-2.0
//! RFC 8986 SRv6 Locator + Endpoint Behavior SID allocation for Virtax workers & VNIs.
//!
//! Address layout (128 bits, `48/16/32/32` split under cluster `/48`):
//! - `[0..6]`  (48 bits): cluster Locator Block (e.g. `fd1f:b15d:3ec4`)
//! - `[6..8]`  (16 bits): Locator Node ID (`worker_id: u16`)
//! - `[8..12]` (32 bits): Function ID = `(behavior_tag << 24) | (vni & 0x00ff_ffff)`
//! - `[12..16]`(32 bits): Argument (zero by default)

/// Verified IANA SRv6 Endpoint Behavior code points (RFC 8986 §4.2, §4.6–4.8, §10.2).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointBehavior {
    /// End.X: Endpoint with Layer-3 cross-connect to an adjacent node (RFC 8986 §4.2).
    EndX = 5,
    /// End.DT6: Decapsulate and lookup IPv6 table (RFC 8986 §4.6).
    EndDt6 = 18,
    /// End.DT4: Decapsulate and lookup IPv4 table (RFC 8986 §4.7).
    EndDt4 = 19,
    /// End.DT46: Decapsulate and lookup unified IPv4/IPv6 VRF table (RFC 8986 §4.8).
    EndDt46 = 20,
}

impl EndpointBehavior {
    pub const fn code(self) -> u16 {
        self as u16
    }

    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            5 => Some(Self::EndX),
            18 => Some(Self::EndDt6),
            19 => Some(Self::EndDt4),
            20 => Some(Self::EndDt46),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EndX => "End.X",
            Self::EndDt6 => "End.DT6",
            Self::EndDt4 => "End.DT4",
            Self::EndDt46 => "End.DT46",
        }
    }
}

/// RFC 9252 SRv6 SID Structure bit lengths (sum = 128).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SidStructure {
    pub locator_block_len: u8,
    pub locator_node_len: u8,
    pub function_len: u8,
    pub argument_len: u8,
    pub transposition_len: u8,
    pub transposition_offset: u8,
}

impl SidStructure {
    /// Virtax default: 48-bit cluster block + 16-bit worker node + 32-bit function + 32-bit arg.
    pub const VIRTAX_DEFAULT: Self = Self {
        locator_block_len: 48,
        locator_node_len: 16,
        function_len: 32,
        argument_len: 32,
        transposition_len: 0,
        transposition_offset: 0,
    };

    pub const fn is_valid(self) -> bool {
        let sum_ok = (self.locator_block_len as u16)
            + (self.locator_node_len as u16)
            + (self.function_len as u16)
            + (self.argument_len as u16)
            == 128;
        let trans_ok = self.transposition_len == 0
            || (self.transposition_len as u16) + (self.transposition_offset as u16) <= 128;
        sum_ok && trans_ok
    }
}

/// Allocates a deterministic 128-bit SRv6 SID for `(cluster_block_48, worker_id, behavior, vni)`.
/// Supports full 24-bit VXLAN/Geneve/EVPN VNIs (`0..=0x00ff_ffff`).
pub fn allocate_sid(
    cluster_block: [u8; 6],
    worker_id: u16,
    behavior: EndpointBehavior,
    vni: u32,
) -> Option<[u8; 16]> {
    if vni > 0x00ff_ffff {
        return None;
    }
    let mut sid = [0u8; 16];
    sid[0..6].copy_from_slice(&cluster_block);
    sid[6..8].copy_from_slice(&worker_id.to_be_bytes());
    let func: u32 = (u32::from(behavior.code() as u8) << 24) | (vni & 0x00ff_ffff);
    sid[8..12].copy_from_slice(&func.to_be_bytes());
    Some(sid)
}

/// Extracts `(worker_id, behavior, vni)` back from a Virtax-formatted SRv6 SID.
pub fn decode_sid(cluster_block: [u8; 6], sid: [u8; 16]) -> Option<(u16, EndpointBehavior, u32)> {
    if sid[0..6] != cluster_block || sid[12..16] != [0; 4] {
        return None;
    }
    let worker_id = u16::from_be_bytes([sid[6], sid[7]]);
    let func = u32::from_be_bytes([sid[8], sid[9], sid[10], sid[11]]);
    let behavior = EndpointBehavior::from_code((func >> 24) as u16)?;
    let vni = func & 0x00ff_ffff;
    Some((worker_id, behavior, vni))
}

/// Formats a 16-byte SRv6 SID as a canonical full colon-hex string (helper for tests/CLI).
pub fn format_sid(sid: [u8; 16]) -> String {
    std::net::Ipv6Addr::from(sid).to_string()
}
