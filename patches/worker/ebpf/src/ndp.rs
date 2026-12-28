// SPDX-License-Identifier: GPL-2.0-only
// Matches upstream boxd-sh/virtax REUSE.toml for worker/ebpf/**.
//! Drop-in IPv6 extension for `boxd-sh/virtax/worker/ebpf/src/ndp.rs`.
//! Replaces IPv4-only `arp.rs` logic for ICMPv6 Neighbor Solicitation (type 135)
//! and Router Solicitation (type 133) directly inside the tap TC eBPF program.
//!
//! Integration point: `worker/ebpf/src/main.rs` -> `mod ndp;`
//! Called from `worker/ebpf/src/machine.rs` when `ethertype == 0x86DD && next_header == 58`.

#![allow(dead_code)]

pub const ETHERTYPE_IPV6: [u8; 2] = [0x86, 0xdd];
pub const NEXT_HEADER_ICMPV6: u8 = 58;
pub const ICMPV6_PACKET_TOO_BIG: u8 = 2;
pub const ICMPV6_RS: u8 = 133;
pub const ICMPV6_RA: u8 = 134;
pub const ICMPV6_NS: u8 = 135;
pub const ICMPV6_NA: u8 = 136;

/// TCP MSS clamp for IPv6 over Geneve UDP/6082 (`1450 - 40 - 20 = 1390`).
pub const IPV6_TCP_MSS_CLAMP: u16 = 1390;

/// Always allow ICMPv6 Type 2 (Packet Too Big) so PMTUD never black-holes
/// over Geneve (RFC 4890 / RFC 8200).
#[inline(always)]
pub fn is_essential_pmtud(icmpv6_type: u8) -> bool {
    icmpv6_type == ICMPV6_PACKET_TOO_BIG
}

/// Returns the MSS to write into an IPv6 TCP SYN/SYN-ACK option.
#[inline(always)]
pub fn clamped_mss(offered: u16) -> u16 {
    if offered > IPV6_TCP_MSS_CLAMP {
        IPV6_TCP_MSS_CLAMP
    } else {
        offered
    }
}

/// Mirrors `virtax_network_maps::Address` widened to 128 bits.
pub type Address6 = [u8; 16];

/// Fixed gateway link-local address present on every Virtax dual-stack tap.
pub const GATEWAY_LL: Address6 = [
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
];

/// Verifies whether an incoming IPv6 source is valid on this tap:
/// - exact assigned ULA `/128`
/// - exact derived link-local `fe80::/64`
/// - unspecified `::` strictly for RFC 4862 DAD NS or initial RS
#[inline(always)]
pub fn source_allowed(
    src: &Address6,
    own_ula: &Address6,
    own_ll: &Address6,
    is_icmpv6_dad_or_rs: bool,
) -> bool {
    if src == own_ula || src == own_ll {
        return true;
    }
    if is_icmpv6_dad_or_rs && *src == [0u8; 16] {
        return true;
    }
    false
}

/// Checks whether a destination is RFC 4291 solicited-node multicast (`ff02::1:ffXX:XXXX`)
/// or all-routers link-local (`ff02::2`), which must pass into the inline NDP responder
/// instead of being dropped by the general multicast guard.
#[inline(always)]
pub fn is_ndp_multicast(dst: &Address6) -> bool {
    let all_routers = [
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
    ];
    if *dst == all_routers {
        return true;
    }
    dst[0] == 0xff
        && dst[1] == 0x02
        && dst[2..11] == [0; 9]
        && dst[11] == 0x01
        && dst[12] == 0xff
}

/// Constant Geneve-safe MTU advertised in Router Advertisement Option 5.
/// 1500 (underlay) - 50 (Geneve UDP/6082 outer header) = 1450 >= 1280 (RFC 8200 min).
pub const RA_MTU: u32 = 1450;
