// SPDX-License-Identifier: GPL-2.0-only
// Matches upstream boxd-sh/virtax REUSE.toml for worker/ebpf/**.
//! Dual-stack IPv6 NDP + SLAAC Router Advertisement + PMTUD TCX classifier for Virtax.
//!
//! Designed to run at `TCX ingress` `Order::First` ahead of `at_the_machine`:
//! - Non-IPv6 frames (IPv4, ARP) return `TC_ACT_UNSPEC` (`TCX_NEXT`) and fall straight
//!   through untouched to Virtax's existing `at_the_machine` classifier.
//! - Guest DAD NS probes (`src == ::` or non-gateway target) pass cleanly so Linux
//!   promotes `fe80::.../64` from `tentative` to `preferred` (never spoofing `dadfailed`).
//! - Gateway NS probes (`target == fe80::1`) return an inline 32-byte NA (`R=1,S=1,O=1`).
//! - Router Solicitations (`type == 133`) return an inline 88-byte SLAAC RA (`A=1,L=0`,
//!   Option 1 Source LL `gw_mac`, Option 5 MTU `1450`, Option 3 `/64` prefix, Option 25
//!   RDNSS `fe80::1`) via `ctx.change_tail(142, 0)` + `bpf_redirect(ifindex, 0)`.
//! - ICMPv6 Type 2 (Packet Too Big) and other IPv6 traffic return `TC_ACT_OK` so live
//!   IPv6 flows (`curl -6`, PMTUD) reach the host stack instead of dropping with `NotIpv4`.

use aya_ebpf::bindings::{TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC};
use aya_ebpf::helpers::bpf_redirect;
use aya_ebpf::programs::TcContext;
use virtax_network_maps::{Address, Config, hardware};

use crate::packet::{self, ETHERNET, same};

pub const IPV6_ETHERTYPE: [u8; 2] = [0x86, 0xdd];
const NEXT_ICMPV6: u8 = 58;
const IPV6_HDR: usize = 40;
const ICMP_OFF: usize = ETHERNET + IPV6_HDR;
const NA_TOTAL: usize = ETHERNET + IPV6_HDR + 32; // 86 bytes
const RA_LEN: usize = 88;
const RA_TOTAL: usize = ETHERNET + IPV6_HDR + RA_LEN; // 142 bytes

const ICMPV6_PACKET_TOO_BIG: u8 = 2;
const ICMPV6_RS: u8 = 133;
const ICMPV6_RA: u8 = 134;
const ICMPV6_NS: u8 = 135;
const ICMPV6_NA: u8 = 136;

const GW_LL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
const ALL_NODES: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
const UNSPECIFIED: [u8; 16] = [0; 16];

/// Geneve UDP/6082 safe inner MTU & TCP MSS clamp (`1450 - 40 - 20`).
pub const RA_MTU: u32 = 1450;
#[allow(dead_code)]
pub const IPV6_TCP_MSS_CLAMP: u16 = 1390;

#[inline(always)]
fn fold_sum(mut sum: u32) -> u16 {
    // Bounded 2-step carry fold (zero loops for the Linux BPF verifier).
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}

#[inline(always)]
fn sum16(bytes: &[u8; 16]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while i < 16 {
        sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    sum
}

#[inline(always)]
fn sum_u16_words<const N: usize>(bytes: &[u8; N]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < N {
        sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    sum
}

/// Deterministic tenant `/64` prefix carved under `fd1f:b15d:3ec4::/48`
/// (`own[1]`/`own[2]` from the tap's IPv4 address gives unique per-net `/64`s).
#[inline(always)]
fn tenant_prefix(own: Address) -> [u8; 16] {
    [
        0xfd, 0x1f, 0xb1, 0x5d, 0x3e, 0xc4, own[1], own[2], 0, 0, 0, 0, 0, 0, 0, 0,
    ]
}

#[inline(always)]
fn write_l2_l3(
    ctx: &TcContext,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    payload_len: u16,
    dst_ip: [u8; 16],
) -> Option<()> {
    let mut eth = [0u8; 14];
    eth[..6].copy_from_slice(&dst_mac);
    eth[6..12].copy_from_slice(&src_mac);
    eth[12..14].copy_from_slice(&IPV6_ETHERTYPE);
    ctx.store(0, &eth, 0).ok()?;

    let mut ip = [0u8; 40];
    ip[0] = 0x60; // version 6
    ip[4..6].copy_from_slice(&payload_len.to_be_bytes());
    ip[6] = NEXT_ICMPV6;
    ip[7] = 255; // RFC 4861 §7.1.2 Hop Limit = 255
    ip[8..24].copy_from_slice(&GW_LL);
    ip[24..40].copy_from_slice(&dst_ip);
    ctx.store(ETHERNET, &ip, 0).ok()
}

#[inline(always)]
fn gateway_mac(config: &Config, own: Address) -> [u8; 6] {
    let raw = hardware(config.gateway);
    if same(&config.gateway, &[0, 0, 0, 0]) {
        hardware([own[0], own[1], own[2], 1])
    } else {
        raw
    }
}

#[inline(never)]
fn reply_na(
    ctx: &mut TcContext,
    config: &Config,
    own: Address,
    guest_mac: [u8; 6],
    reply_dst: [u8; 16],
) -> i32 {
    let ifindex = packet::fields(ctx).ifindex;
    if ctx.change_tail(NA_TOTAL as u32, 0).is_err() {
        return TC_ACT_SHOT;
    }
    let gw_mac = gateway_mac(config, own);
    if write_l2_l3(ctx, guest_mac, gw_mac, 32, reply_dst).is_none() {
        return TC_ACT_SHOT;
    }

    let mut na = [0u8; 32];
    na[0] = ICMPV6_NA;
    na[4] = 0xe0; // R=1, S=1, O=1
    na[8..24].copy_from_slice(&GW_LL);
    na[24] = 2; // Option 2: Target Link-Layer Address
    na[25] = 1; // 8 bytes
    na[26..32].copy_from_slice(&gw_mac);

    let sum = sum16(&GW_LL) + sum16(&reply_dst) + 32u32 + u32::from(NEXT_ICMPV6) + sum_u16_words(&na);
    na[2..4].copy_from_slice(&fold_sum(sum).to_be_bytes());

    if ctx.store(ICMP_OFF, &na, 0).is_err() {
        return TC_ACT_SHOT;
    }
    // SAFETY: bpf_redirect only records egress target tap device (matches dhcp.rs:116).
    let action = unsafe { bpf_redirect(ifindex, 0) };
    i32::try_from(action).unwrap_or(TC_ACT_SHOT)
}

#[inline(never)]
fn reply_ra(
    ctx: &mut TcContext,
    config: &Config,
    own: Address,
    guest_mac: [u8; 6],
    src_ip: [u8; 16],
) -> i32 {
    let ifindex = packet::fields(ctx).ifindex;
    if ctx.change_tail(RA_TOTAL as u32, 0).is_err() {
        return TC_ACT_SHOT;
    }
    let gw_mac = gateway_mac(config, own);
    let reply_dst = if same(&src_ip, &UNSPECIFIED) {
        ALL_NODES
    } else {
        src_ip
    };
    if write_l2_l3(ctx, guest_mac, gw_mac, RA_LEN as u16, reply_dst).is_none() {
        return TC_ACT_SHOT;
    }

    let prefix = tenant_prefix(own);
    let mut ra = [0u8; RA_LEN];
    // RA header (16 B)
    ra[0] = ICMPV6_RA;
    ra[4] = 64; // Cur Hop Limit
    ra[6..8].copy_from_slice(&1800u16.to_be_bytes()); // Router Lifetime = 1800 s
    // Option 1: Source Link-Layer Address (8 B at offset 16)
    ra[16] = 1;
    ra[17] = 1;
    ra[18..24].copy_from_slice(&gw_mac);
    // Option 5: MTU = 1450 (8 B at offset 24)
    ra[24] = 5;
    ra[25] = 1;
    ra[28..32].copy_from_slice(&RA_MTU.to_be_bytes());
    // Option 3: Prefix Information (32 B at offset 32) — A=1, L=0 (routed tap, no bridge)
    ra[32] = 3;
    ra[33] = 4;
    ra[34] = 64; // /64 prefix length
    ra[35] = 0x40; // A=1, L=0
    ra[36..40].copy_from_slice(&86400u32.to_be_bytes()); // Valid Lifetime
    ra[40..44].copy_from_slice(&14400u32.to_be_bytes()); // Preferred Lifetime
    ra[48..64].copy_from_slice(&prefix);
    // Option 25: RDNSS = fe80::1 (24 B at offset 64, RFC 8106)
    ra[64] = 25;
    ra[65] = 3;
    ra[68..72].copy_from_slice(&1800u32.to_be_bytes());
    ra[72..88].copy_from_slice(&GW_LL);

    let sum = sum16(&GW_LL)
        + sum16(&reply_dst)
        + (RA_LEN as u32)
        + u32::from(NEXT_ICMPV6)
        + sum_u16_words(&ra);
    ra[2..4].copy_from_slice(&fold_sum(sum).to_be_bytes());

    if ctx.store(ICMP_OFF, &ra, 0).is_err() {
        return TC_ACT_SHOT;
    }
    // SAFETY: bpf_redirect only records egress target tap device (matches dhcp.rs:116).
    let action = unsafe { bpf_redirect(ifindex, 0) };
    i32::try_from(action).unwrap_or(TC_ACT_SHOT)
}

/// Companion TCX ingress action handler for IPv6 on a Virtax tap device.
/// Returns `TC_ACT_UNSPEC` (`TCX_NEXT`) for non-IPv6 packets so IPv4/ARP continue
/// to `at_the_machine`.
#[inline(always)]
pub fn handle_ipv6_action(
    ctx: &mut TcContext,
    config: &Config,
    own: Address,
) -> i32 {
    let Ok(eth_kind) = ctx.load::<[u8; 2]>(12) else {
        return TC_ACT_UNSPEC;
    };
    if !same(&eth_kind, &IPV6_ETHERTYPE) {
        return TC_ACT_UNSPEC;
    }

    let Ok(eth_src) = ctx.load::<[u8; 6]>(6) else {
        return TC_ACT_SHOT;
    };
    let Ok(ver_tc) = ctx.load::<u8>(ETHERNET) else {
        return TC_ACT_SHOT;
    };
    if (ver_tc >> 4) != 6 {
        return TC_ACT_SHOT;
    }
    let Ok(next_hdr) = ctx.load::<u8>(ETHERNET + 6) else {
        return TC_ACT_SHOT;
    };
    if next_hdr != NEXT_ICMPV6 {
        // Let non-ICMPv6 IPv6 traffic (TCP/UDP, e.g. curl -6) pass cleanly.
        return TC_ACT_OK;
    }

    let Ok(src_ip) = ctx.load::<[u8; 16]>(ETHERNET + 8) else {
        return TC_ACT_SHOT;
    };
    let Ok(icmp_type) = ctx.load::<u8>(ICMP_OFF) else {
        return TC_ACT_SHOT;
    };

    if icmp_type == ICMPV6_PACKET_TOO_BIG {
        return TC_ACT_OK;
    }

    let is_dad_or_rs = icmp_type == ICMPV6_NS || icmp_type == ICMPV6_RS;
    if same(&src_ip, &UNSPECIFIED) && !is_dad_or_rs {
        return TC_ACT_SHOT;
    }

    if icmp_type == ICMPV6_RS {
        return reply_ra(ctx, config, own, eth_src, src_ip);
    }

    if icmp_type == ICMPV6_NS {
        let Ok(target) = ctx.load::<[u8; 16]>(ICMP_OFF + 8) else {
            return TC_ACT_SHOT;
        };
        if same(&src_ip, &UNSPECIFIED) || !same(&target, &GW_LL) {
            // Never spoof conflict NA for guest DAD or non-gateway target.
            return TC_ACT_OK;
        }
        return reply_na(ctx, config, own, eth_src, src_ip);
    }

    TC_ACT_OK
}
