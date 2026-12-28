// SPDX-License-Identifier: Apache-2.0
//! RFC 9252 BGP Prefix-SID Attribute (Type 40) codec for EVPN-over-SRv6 overlay routes.
//! Designed to slot directly beside `boxd-sh/virtax/fabric/src/wire.rs`.

use crate::sid::{EndpointBehavior, SidStructure};

/// BGP Path Attribute Type 40 (RFC 8669 / RFC 9252).
pub const BGP_ATTR_PREFIX_SID: u8 = 40;
/// Optional (0x80) | Transitive (0x40) flags.
pub const BGP_ATTR_FLAGS_OPT_TRANS: u8 = 0xc0;
/// RFC 9252 SRv6 L3 Service TLV Type.
pub const SRV6_L3_SERVICE_TLV: u8 = 5;
/// RFC 9252 SRv6 SID Information Sub-TLV Type.
pub const SRV6_SID_INFO_SUB_TLV: u8 = 1;
/// RFC 9252 SRv6 SID Structure Sub-Sub-TLV Type.
pub const SRV6_SID_STRUCTURE_SUB_SUB_TLV: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Srv6ServiceAnnouncement {
    pub sid: [u8; 16],
    pub behavior: EndpointBehavior,
    pub flags: u8,
    pub structure: Option<SidStructure>,
}

/// Encodes a complete RFC 9252 BGP Prefix-SID Path Attribute (Type 40) carrying one
/// SRv6 L3 Service TLV (Type 5) -> SID Information Sub-TLV (Type 1) -> optional SID Structure.
pub fn encode_prefix_sid_attr(ann: &Srv6ServiceAnnouncement) -> Option<Vec<u8>> {
    let mut sub_sub = Vec::new();
    if let Some(st) = ann.structure {
        if !st.is_valid() {
            return None;
        }
        sub_sub.push(SRV6_SID_STRUCTURE_SUB_SUB_TLV);
        sub_sub.extend_from_slice(&6u16.to_be_bytes());
        sub_sub.push(st.locator_block_len);
        sub_sub.push(st.locator_node_len);
        sub_sub.push(st.function_len);
        sub_sub.push(st.argument_len);
        sub_sub.push(st.transposition_len);
        sub_sub.push(st.transposition_offset);
    }

    // SID Information Sub-TLV body: reserved(1) + sid(16) + flags(1) + behavior(2) + reserved(1) + sub_sub
    let sub_body_len = 21 + sub_sub.len();
    let mut sub_tlv = Vec::with_capacity(3 + sub_body_len);
    sub_tlv.push(SRV6_SID_INFO_SUB_TLV);
    sub_tlv.extend_from_slice(&(sub_body_len as u16).to_be_bytes());
    sub_tlv.push(0); // reserved
    sub_tlv.extend_from_slice(&ann.sid);
    sub_tlv.push(ann.flags);
    sub_tlv.extend_from_slice(&ann.behavior.code().to_be_bytes());
    sub_tlv.push(0); // reserved
    sub_tlv.extend_from_slice(&sub_sub);

    // L3 Service TLV body: reserved(1) + sub_tlv
    let tlv_body_len = 1 + sub_tlv.len();
    let mut tlv = Vec::with_capacity(3 + tlv_body_len);
    tlv.push(SRV6_L3_SERVICE_TLV);
    tlv.extend_from_slice(&(tlv_body_len as u16).to_be_bytes());
    tlv.push(0); // reserved
    tlv.extend_from_slice(&sub_tlv);

    // Full BGP Path Attribute (flags + type + length + value)
    let mut attr = Vec::with_capacity(3 + tlv.len());
    attr.push(BGP_ATTR_FLAGS_OPT_TRANS);
    attr.push(BGP_ATTR_PREFIX_SID);
    attr.push(tlv.len() as u8);
    attr.extend_from_slice(&tlv);
    Some(attr)
}

/// Decodes and validates an RFC 9252 BGP Prefix-SID Path Attribute (Type 40).
/// Intentionally handles single-TLV, non-extended-length (`0xC0`) attributes with an
/// optional SID Structure Sub-Sub-TLV; full speakers should also handle `0xD0` and skip
/// unknown Sub-Sub-TLVs.
pub fn decode_prefix_sid_attr(bytes: &[u8]) -> Option<Srv6ServiceAnnouncement> {
    if bytes.len() < 3 + 3 + 1 + 3 + 21 {
        return None;
    }
    if bytes[0] != BGP_ATTR_FLAGS_OPT_TRANS || bytes[1] != BGP_ATTR_PREFIX_SID {
        return None;
    }
    let attr_len = bytes[2] as usize;
    if bytes.len() != 3 + attr_len {
        return None;
    }
    let tlv = &bytes[3..];
    if tlv[0] != SRV6_L3_SERVICE_TLV {
        return None;
    }
    let tlv_len = u16::from_be_bytes([tlv[1], tlv[2]]) as usize;
    if tlv.len() != 3 + tlv_len || tlv_len < 1 + 3 + 21 {
        return None;
    }
    let sub = &tlv[4..]; // skip tlv header (3) + reserved (1)
    if sub[0] != SRV6_SID_INFO_SUB_TLV {
        return None;
    }
    let sub_len = u16::from_be_bytes([sub[1], sub[2]]) as usize;
    if sub.len() != 3 + sub_len || sub_len < 21 {
        return None;
    }
    let body = &sub[3..];
    let mut sid = [0u8; 16];
    sid.copy_from_slice(&body[1..17]);
    let flags = body[17];
    let behavior_code = u16::from_be_bytes([body[18], body[19]]);
    let behavior = EndpointBehavior::from_code(behavior_code)?;

    let rest = &body[21..];
    let structure = if rest.is_empty() {
        None
    } else if rest.len() == 9
        && rest[0] == SRV6_SID_STRUCTURE_SUB_SUB_TLV
        && u16::from_be_bytes([rest[1], rest[2]]) == 6
    {
        let st = SidStructure {
            locator_block_len: rest[3],
            locator_node_len: rest[4],
            function_len: rest[5],
            argument_len: rest[6],
            transposition_len: rest[7],
            transposition_offset: rest[8],
        };
        if !st.is_valid() {
            return None;
        }
        Some(st)
    } else {
        return None;
    };

    Some(Srv6ServiceAnnouncement {
        sid,
        behavior,
        flags,
        structure,
    })
}
