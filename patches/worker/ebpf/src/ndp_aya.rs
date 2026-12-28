// SPDX-License-Identifier: GPL-2.0-only
// Matches upstream boxd-sh/virtax REUSE.toml for worker/ebpf/**.
//! Dual-stack IPv6 security, NDP/SLAAC, PMTUD, TCP MSS clamp & 128-bit egress TCX classifier.
//!
//! Runs at `TCX ingress` `Order::First` ahead of `at_the_machine`:
//! - Non-IPv6 frames (IPv4, ARP) return `TC_ACT_UNSPEC` (`TCX_NEXT`) untouched.
//! - Anti-spoofing enforces both guest EUI-64 MAC and source IPv6 (`::` strictly for
//!   RFC 4862 DAD NS to solicited-node multicast, RS to `ff02::2`, or MLDv2 to `ff02::16`).
//! - Blocks guest-originated rogue RA (134), Redirect (137), and router-flag NA (136, `R=1`).
//! - Drops IPv6 extension headers (`43` Routing, `44` Fragment, `60` DstOpts, unknown); allows
//!   one bounded Hop-by-Hop (`0`) Router Alert strictly for RFC 3810 MLDv2 reports to `ff02::16`.
//! - Validates RFC 4861 Hop Limit == 255 and ICMPv6 code == 0 on RS/NS.
//! - Inline `RS -> 88B RA` (`A=1, L=0`, Option 5 MTU `1450`, Option 25 RDNSS `fe80::1`) and
//!   `NS -> 32B NA` (`R=1, S=1, O=1`, for both `fe80::1` and tenant `::1`).
//! - Enforces multicast, gateway (`fe80::1` / tenant `::1` -> DNS `:53` + Echo), `VX_NODES6`
//!   node-guard, and `VX_EGRESS6` (`MOST_RULES = 32`, fail-closed) on every packet including PMTUD.
//! - Bounded TLV TCP SYN MSS clamp lowers offered MSS > `1390` to `1390` (even after NOP/other opts).

use aya_ebpf::bindings::{TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC};
use aya_ebpf::helpers::bpf_redirect;
use aya_ebpf::macros::map;
use aya_ebpf::maps::Array;
use aya_ebpf::programs::TcContext;
use virtax_network_maps::{Address, Config, hardware};

use crate::packet::{self, ETHERNET, same};

pub const IPV6_ETHERTYPE: [u8; 2] = [0x86, 0xdd];
const NEXT_HBH: u8 = 0;
const NEXT_TCP: u8 = 6;
const NEXT_UDP: u8 = 17;
const NEXT_ICMPV6: u8 = 58;
const IPV6_HDR: usize = 40;
const L4_OFF: usize = ETHERNET + IPV6_HDR; // 54
const NA_TOTAL: usize = L4_OFF + 32; // 86
const RA_LEN: usize = 88;
const RA_TOTAL: usize = L4_OFF + RA_LEN; // 142

const ICMPV6_PACKET_TOO_BIG: u8 = 2;
const ICMPV6_ECHO_REQ: u8 = 128;
const ICMPV6_ECHO_REP: u8 = 129;
const ICMPV6_RS: u8 = 133;
const ICMPV6_RA: u8 = 134;
const ICMPV6_NS: u8 = 135;
const ICMPV6_NA: u8 = 136;
const ICMPV6_REDIRECT: u8 = 137;
const ICMPV6_MLDV2: u8 = 143;

const GW_LL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
const ALL_NODES: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
const ALL_ROUTERS: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
const MLDV2_ALL: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16];
const UNSPECIFIED: [u8; 16] = [0; 16];

/// Geneve UDP/6082 safe inner MTU & TCP MSS clamp (`1450 - 40 - 20 = 1390`).
/// Note: Virtax ingress public ports clamp further to `1360` (`docs.virtax.dev/internals/ingress.md`).
pub const RA_MTU: u32 = 1450;
pub const IPV6_TCP_MSS_CLAMP: u16 = 1390;
pub const MOST_RULES: u32 = 32;
pub const MOST_NODES: u32 = 8;

/// Reason counters exposed to userspace / BPF_PROG_TEST_RUN verifier.
pub const R_TOTAL_IPV6: u32 = 0;
pub const R_NON_IPV6: u32 = 1;
pub const R_DROP_MALFORMED: u32 = 2;
pub const R_DROP_SPOOF_MAC: u32 = 3;
pub const R_DROP_SPOOF_SRC_IP: u32 = 4;
pub const R_DROP_MULTICAST: u32 = 5;
pub const R_REPLY_RA: u32 = 6;
pub const R_REPLY_NA: u32 = 7;
pub const R_PASS_DAD_NS: u32 = 8;
pub const R_PASS_PMTUD: u32 = 9;
pub const R_PASS_GW_DNS: u32 = 10;
pub const R_DROP_GW_PORT: u32 = 11;
pub const R_DROP_NODE_GUARD: u32 = 12;
pub const R_PASS_EGRESS_ALLOW: u32 = 13;
pub const R_DROP_EGRESS_DENY: u32 = 14;
pub const R_MSS_CLAMPED: u32 = 15;
pub const R_DROP_ROGUE_ICMP: u32 = 16;
pub const R_DROP_EXT_HDR: u32 = 17;
pub const R_PASS_MLDV2: u32 = 18;
pub const R_PASS_GW_ECHO: u32 = 19;

pub const EGRESS_UNSET: u32 = 0;
pub const EGRESS_NONE: u32 = 1;
pub const EGRESS_EVERYTHING: u32 = 2;
pub const EGRESS_RULES: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Rule6 {
    pub address: [u8; 16],
    pub mask: [u8; 16],
    pub protocol: u8, // 0 = any
    pub allow: u8,    // 1 = allow, 0 = deny
    pub first: u16,
    pub last: u16,
    pub active: u8, // 1 = occupied rule slot
    pub _pad: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NodePrefix6 {
    pub address: [u8; 16],
    pub mask: [u8; 16],
    pub active: u8,
    pub _pad: [u8; 7],
}

#[map]
static VX_REASONS: Array<u64> = Array::with_max_entries(20, 0);

/// Mode at index 0: 0 = Unset (fail-closed), 1 = None, 2 = Everything, 3 = Rules.
#[map]
static VX_EGRESS_CFG: Array<u32> = Array::with_max_entries(1, 0);

#[map]
static VX_EGRESS6: Array<Rule6> = Array::with_max_entries(MOST_RULES, 0);

#[map]
static VX_NODES6: Array<NodePrefix6> = Array::with_max_entries(MOST_NODES, 0);

#[inline(always)]
fn count(idx: u32) {
    if let Some(p) = VX_REASONS.get_ptr_mut(idx) {
        // SAFETY: per-counter diagnostic telemetry; exact atomicity not required for verdicts.
        unsafe { *p += 1 };
    }
}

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

/// Derives tenant `/64` prefix using `config.mask` (supports `/16` and `/24` IPv4 subnets;
/// `/25`+ masks would also need `own[3]`).
#[inline(always)]
fn tenant_prefix(config: &Config, own: Address) -> [u8; 16] {
    let net1 = own[1] & config.mask[1];
    let net2 = own[2] & config.mask[2];
    [
        0xfd, 0x1f, 0xb1, 0x5d, 0x3e, 0xc4, net1, net2, 0, 0, 0, 0, 0, 0, 0, 0,
    ]
}

#[inline(always)]
fn tenant_gw(config: &Config, own: Address) -> [u8; 16] {
    let mut gw = tenant_prefix(config, own);
    gw[15] = 1;
    gw
}

#[inline(always)]
fn eui64_iid(mac: [u8; 6]) -> [u8; 8] {
    [
        mac[0] ^ 0x02,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ]
}

#[inline(always)]
fn guest_ll(mac: [u8; 6]) -> [u8; 16] {
    let iid = eui64_iid(mac);
    [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, iid[0], iid[1], iid[2], iid[3], iid[4], iid[5], iid[6],
        iid[7],
    ]
}

#[inline(always)]
fn guest_ula(config: &Config, own: Address, mac: [u8; 6]) -> [u8; 16] {
    let mut ip = tenant_prefix(config, own);
    let iid = eui64_iid(mac);
    ip[8..16].copy_from_slice(&iid);
    ip
}

#[inline(always)]
fn matches_masked(ip: &[u8; 16], net: &[u8; 16], mask: &[u8; 16]) -> bool {
    let mut i = 0;
    while i < 16 {
        if (ip[i] & mask[i]) != (net[i] & mask[i]) {
            return false;
        }
        i += 1;
    }
    true
}

#[inline(always)]
fn is_solicited_node(dst: &[u8; 16]) -> bool {
    dst[0] == 0xff
        && dst[1] == 0x02
        && dst[2] == 0
        && dst[3] == 0
        && dst[4] == 0
        && dst[5] == 0
        && dst[6] == 0
        && dst[7] == 0
        && dst[8] == 0
        && dst[9] == 0
        && dst[10] == 0
        && dst[11] == 0x01
        && dst[12] == 0xff
}

#[inline(always)]
fn gateway_mac(config: &Config, own: Address) -> [u8; 6] {
    if same(&config.gateway, &[0, 0, 0, 0]) {
        hardware([
            own[0] & config.mask[0],
            own[1] & config.mask[1],
            own[2] & config.mask[2],
            (own[3] & config.mask[3]) | 1,
        ])
    } else {
        hardware(config.gateway)
    }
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
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&payload_len.to_be_bytes());
    ip[6] = NEXT_ICMPV6;
    ip[7] = 255; // RFC 4861 §7.1.2 Hop Limit = 255
    ip[8..24].copy_from_slice(&GW_LL);
    ip[24..40].copy_from_slice(&dst_ip);
    ctx.store(ETHERNET, &ip, 0).ok()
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
    let Ok(target) = ctx.load::<[u8; 16]>(L4_OFF + 8) else {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    };
    if ctx.change_tail(NA_TOTAL as u32, 0).is_err() {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    }
    let gw_mac = gateway_mac(config, own);
    if write_l2_l3(ctx, guest_mac, gw_mac, 32, reply_dst).is_none() {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    }

    let mut na = [0u8; 32];
    na[0] = ICMPV6_NA;
    na[4] = 0xe0; // R=1, S=1, O=1
    na[8..24].copy_from_slice(&target);
    na[24] = 2; // Option 2: Target Link-Layer Address
    na[25] = 1; // 8 bytes
    na[26..32].copy_from_slice(&gw_mac);

    let sum = sum16(&GW_LL) + sum16(&reply_dst) + 32u32 + u32::from(NEXT_ICMPV6) + sum_u16_words(&na);
    na[2..4].copy_from_slice(&fold_sum(sum).to_be_bytes());

    if ctx.store(L4_OFF, &na, 0).is_err() {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    }
    count(R_REPLY_NA);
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
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    }
    let gw_mac = gateway_mac(config, own);
    let reply_dst = if same(&src_ip, &UNSPECIFIED) {
        ALL_NODES
    } else {
        src_ip
    };
    if write_l2_l3(ctx, guest_mac, gw_mac, RA_LEN as u16, reply_dst).is_none() {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    }

    let prefix = tenant_prefix(config, own);
    let mut ra = [0u8; RA_LEN];
    ra[0] = ICMPV6_RA;
    ra[4] = 64;
    ra[6..8].copy_from_slice(&1800u16.to_be_bytes());
    ra[16] = 1; // Source LL
    ra[17] = 1;
    ra[18..24].copy_from_slice(&gw_mac);
    ra[24] = 5; // MTU 1450
    ra[25] = 1;
    ra[28..32].copy_from_slice(&RA_MTU.to_be_bytes());
    ra[32] = 3; // Prefix Information (A=1, L=0 routed tap)
    ra[33] = 4;
    ra[34] = 64;
    ra[35] = 0x40;
    ra[36..40].copy_from_slice(&86400u32.to_be_bytes());
    ra[40..44].copy_from_slice(&14400u32.to_be_bytes());
    ra[48..64].copy_from_slice(&prefix);
    ra[64] = 25; // RDNSS = fe80::1
    ra[65] = 3;
    ra[68..72].copy_from_slice(&1800u32.to_be_bytes());
    ra[72..88].copy_from_slice(&GW_LL);

    let sum = sum16(&GW_LL)
        + sum16(&reply_dst)
        + (RA_LEN as u32)
        + u32::from(NEXT_ICMPV6)
        + sum_u16_words(&ra);
    ra[2..4].copy_from_slice(&fold_sum(sum).to_be_bytes());

    if ctx.store(L4_OFF, &ra, 0).is_err() {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    }
    count(R_REPLY_RA);
    // SAFETY: bpf_redirect only records egress target tap device (matches dhcp.rs:116).
    let action = unsafe { bpf_redirect(ifindex, 0) };
    i32::try_from(action).unwrap_or(TC_ACT_SHOT)
}

/// Checks if destination hits any configured cluster node prefix (`VX_NODES6`).
#[inline(never)]
fn is_node_blocked(dst: &[u8; 16]) -> bool {
    let mut i = 0u32;
    while i < MOST_NODES {
        if let Some(node) = VX_NODES6.get(i) {
            if node.active == 1 && matches_masked(dst, &node.address, &node.mask) {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Evaluates fail-closed 128-bit egress policy (`VX_EGRESS_CFG` + `VX_EGRESS6`).
#[inline(never)]
fn check_egress(dst: &[u8; 16], proto: u8, dport: u16) -> bool {
    let mode = VX_EGRESS_CFG.get(0).copied().unwrap_or(EGRESS_UNSET);
    match mode {
        EGRESS_EVERYTHING => true,
        EGRESS_NONE | EGRESS_UNSET => false,
        EGRESS_RULES => {
            let mut i = 0u32;
            while i < MOST_RULES {
                if let Some(rule) = VX_EGRESS6.get(i) {
                    if rule.active == 0 {
                        i += 1;
                        continue;
                    }
                    let proto_ok = rule.protocol == 0 || rule.protocol == proto;
                    let port_ok = if rule.first == 0 && rule.last == 65535 {
                        true
                    } else if proto == NEXT_TCP || proto == NEXT_UDP {
                        dport >= rule.first && dport <= rule.last
                    } else {
                        false
                    };
                    if proto_ok && port_ok && matches_masked(dst, &rule.address, &rule.mask) {
                        return rule.allow == 1;
                    }
                }
                i += 1;
            }
            // Matches docs.virtax.dev/internals/machine-network.md: unmatched leaves unless deny ::/0.
            true
        }
        _ => false, // unknown mode -> fail-closed drop
    }
}

/// Bounded TLV walk over IPv6 TCP SYN options (up to 12 entries / hdr_len <= 60 B).
/// Clamps MSS > `1390` down to `1390` with RFC 1624 incremental checksum update.
#[inline(never)]
fn clamp_tcp_syn_mss(ctx: &mut TcContext) {
    let Ok(flags) = ctx.load::<u8>(L4_OFF + 13) else {
        return;
    };
    if (flags & 0x02) == 0 {
        return;
    }
    let Ok(data_off) = ctx.load::<u8>(L4_OFF + 12) else {
        return;
    };
    let hdr_len = usize::from((data_off >> 4) * 4);
    if hdr_len < 24 || hdr_len > 60 {
        return;
    }

    let mut off = 20usize;
    let mut step = 0usize;
    while step < 12 && off + 1 < hdr_len {
        let Ok(kind) = ctx.load::<u8>(L4_OFF + off) else {
            return;
        };
        if kind == 0 {
            return; // End of Option List
        }
        if kind == 1 {
            off += 1; // NOP padding
            step += 1;
            continue;
        }
        let Ok(len) = ctx.load::<u8>(L4_OFF + off + 1) else {
            return;
        };
        if len < 2 || off + usize::from(len) > hdr_len {
            return;
        }
        if kind == 2 && len == 4 {
            let mss_off = off + 2;
            let Ok(mss_bytes) = ctx.load::<[u8; 2]>(L4_OFF + mss_off) else {
                return;
            };
            let old_mss = u16::from_be_bytes(mss_bytes);
            if old_mss <= IPV6_TCP_MSS_CLAMP {
                return;
            }
            let new_bytes = IPV6_TCP_MSS_CLAMP.to_be_bytes();
            let Ok(old_csum_bytes) = ctx.load::<[u8; 2]>(L4_OFF + 16) else {
                return;
            };
            let old_csum = u16::from_be_bytes(old_csum_bytes);

            // Handle both even- and odd-aligned MSS offsets properly in 16-bit one's-complement math.
            let new_csum = if (mss_off & 1) == 0 {
                // RFC 1624: HC' = ~(~HC + ~m + m')
                let mut sum = u32::from(!old_csum) + u32::from(!old_mss) + u32::from(IPV6_TCP_MSS_CLAMP);
                sum = (sum & 0xffff) + (sum >> 16);
                sum = (sum & 0xffff) + (sum >> 16);
                !(sum as u16)
            } else {
                let Ok(prev) = ctx.load::<u8>(L4_OFF + mss_off - 1) else {
                    return;
                };
                let Ok(next) = ctx.load::<u8>(L4_OFF + mss_off + 2) else {
                    return;
                };
                let old_w0 = u16::from_be_bytes([prev, mss_bytes[0]]);
                let new_w0 = u16::from_be_bytes([prev, new_bytes[0]]);
                let old_w1 = u16::from_be_bytes([mss_bytes[1], next]);
                let new_w1 = u16::from_be_bytes([new_bytes[1], next]);
                let mut sum = u32::from(!old_csum)
                    + u32::from(!old_w0)
                    + u32::from(new_w0)
                    + u32::from(!old_w1)
                    + u32::from(new_w1);
                sum = (sum & 0xffff) + (sum >> 16);
                sum = (sum & 0xffff) + (sum >> 16);
                !(sum as u16)
            };

            if ctx.store(L4_OFF + mss_off, &new_bytes, 0).is_ok() {
                if ctx.store(L4_OFF + 16, &new_csum.to_be_bytes(), 0).is_ok() {
                    count(R_MSS_CLAMPED);
                } else {
                    let _ = ctx.store(L4_OFF + mss_off, &mss_bytes, 0);
                }
            }
            return;
        }
        off += usize::from(len);
        step += 1;
    }
}

/// Companion TCX ingress handler enforcing dual-stack IPv6 security on a Virtax tap.
#[inline(always)]
pub fn handle_ipv6_action(ctx: &mut TcContext, config: &Config, own: Address) -> i32 {
    let Ok(eth_kind) = ctx.load::<[u8; 2]>(12) else {
        count(R_NON_IPV6);
        return TC_ACT_UNSPEC;
    };
    if !same(&eth_kind, &IPV6_ETHERTYPE) {
        count(R_NON_IPV6);
        return TC_ACT_UNSPEC;
    }
    count(R_TOTAL_IPV6);

    let Ok(eth_src) = ctx.load::<[u8; 6]>(6) else {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    };
    let expected_mac = hardware(own);
    if !same(&eth_src, &expected_mac) {
        count(R_DROP_SPOOF_MAC);
        return TC_ACT_SHOT;
    }

    let Ok(ver_tc) = ctx.load::<u8>(ETHERNET) else {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    };
    if (ver_tc >> 4) != 6 {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    }
    let Ok(next_hdr) = ctx.load::<u8>(ETHERNET + 6) else {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    };
    let Ok(hop_limit) = ctx.load::<u8>(ETHERNET + 7) else {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    };
    let Ok(src_ip) = ctx.load::<[u8; 16]>(ETHERNET + 8) else {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    };
    let Ok(dst_ip) = ctx.load::<[u8; 16]>(ETHERNET + 24) else {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    };

    let src_is_unspec = same(&src_ip, &UNSPECIFIED);
    let src_is_guest = same(&src_ip, &guest_ll(expected_mac))
        || same(&src_ip, &guest_ula(config, own, expected_mac));

    // Allow strictly one RFC 3810 Hop-by-Hop (0) Router Alert header for MLDv2 to ff02::16 (Hop Limit 1).
    if next_hdr == NEXT_HBH {
        let Ok(hbh_hdr) = ctx.load::<[u8; 6]>(L4_OFF) else {
            count(R_DROP_EXT_HDR);
            return TC_ACT_SHOT;
        };
        let mld_off = L4_OFF + 8;
        let router_alert_ok = hbh_hdr[0] == NEXT_ICMPV6
            && hbh_hdr[1] == 0
            && hbh_hdr[2] == 5
            && hbh_hdr[3] == 2
            && hbh_hdr[4] == 0
            && hbh_hdr[5] == 0;
        if router_alert_ok && hop_limit == 1 && same(&dst_ip, &MLDV2_ALL) {
            if let Ok(icmp_hdr) = ctx.load::<[u8; 2]>(mld_off) {
                if icmp_hdr[0] == ICMPV6_MLDV2
                    && icmp_hdr[1] == 0
                    && (src_is_unspec || same(&src_ip, &guest_ll(expected_mac)))
                {
                    count(R_PASS_MLDV2);
                    return TC_ACT_OK;
                }
            }
        }
        count(R_DROP_EXT_HDR);
        return TC_ACT_SHOT;
    }

    // Reject IPv6 extension headers (Routing 43, Fragment 44, DstOpts 60, etc.) to prevent L4 bypass.
    if next_hdr != NEXT_TCP && next_hdr != NEXT_UDP && next_hdr != NEXT_ICMPV6 {
        count(R_DROP_EXT_HDR);
        return TC_ACT_SHOT;
    }

    let gw_ula = tenant_gw(config, own);
    let is_gw = same(&dst_ip, &GW_LL) || same(&dst_ip, &gw_ula);

    // Step 1: ICMPv6 validation (anti-spoof, rogue-RA/Redirect block, strict multicast, NDP/SLAAC).
    if next_hdr == NEXT_ICMPV6 {
        let Ok(icmp_type) = ctx.load::<u8>(L4_OFF) else {
            count(R_DROP_MALFORMED);
            return TC_ACT_SHOT;
        };
        let Ok(icmp_code) = ctx.load::<u8>(L4_OFF + 1) else {
            count(R_DROP_MALFORMED);
            return TC_ACT_SHOT;
        };

        // Block guest-originated rogue RA (134), Redirect (137), and router-flagged NA (136, R=1).
        if icmp_type == ICMPV6_RA || icmp_type == ICMPV6_REDIRECT {
            count(R_DROP_ROGUE_ICMP);
            return TC_ACT_SHOT;
        }
        if icmp_type == ICMPV6_NA {
            let Ok(flags) = ctx.load::<u8>(L4_OFF + 4) else {
                count(R_DROP_MALFORMED);
                return TC_ACT_SHOT;
            };
            if (flags & 0x80) != 0 {
                count(R_DROP_ROGUE_ICMP);
                return TC_ACT_SHOT;
            }
        }

        // Strict source IPv6 anti-spoof (:: strictly for RS/NS/MLDv2).
        let unspec_ok = icmp_type == ICMPV6_NS || icmp_type == ICMPV6_RS || icmp_type == ICMPV6_MLDV2;
        if (src_is_unspec && !unspec_ok) || (!src_is_unspec && !src_is_guest) {
            count(R_DROP_SPOOF_SRC_IP);
            return TC_ACT_SHOT;
        }

        // Strict multicast destinations per ICMPv6 type (never allow ff02::1 or ff02::99).
        if dst_ip[0] == 0xff {
            let mc_ok = (icmp_type == ICMPV6_RS && same(&dst_ip, &ALL_ROUTERS))
                || (icmp_type == ICMPV6_MLDV2 && same(&dst_ip, &MLDV2_ALL))
                || (icmp_type == ICMPV6_NS && is_solicited_node(&dst_ip));
            if !mc_ok {
                count(R_DROP_MULTICAST);
                return TC_ACT_SHOT;
            }
        }

        if icmp_type == ICMPV6_MLDV2 {
            if !same(&dst_ip, &MLDV2_ALL) {
                count(R_DROP_MULTICAST);
                return TC_ACT_SHOT;
            }
            count(R_PASS_MLDV2);
            return TC_ACT_OK;
        }

        if icmp_type == ICMPV6_RS {
            if hop_limit != 255 || icmp_code != 0 || (!same(&dst_ip, &ALL_ROUTERS) && !is_gw) {
                count(R_DROP_MALFORMED);
                return TC_ACT_SHOT;
            }
            return reply_ra(ctx, config, own, eth_src, src_ip);
        }

        if icmp_type == ICMPV6_NS {
            if hop_limit != 255 || icmp_code != 0 {
                count(R_DROP_MALFORMED);
                return TC_ACT_SHOT;
            }
            let Ok(target) = ctx.load::<[u8; 16]>(L4_OFF + 8) else {
                count(R_DROP_MALFORMED);
                return TC_ACT_SHOT;
            };
            if src_is_unspec {
                // RFC 4862 DAD NS must go to solicited-node multicast, never unicast node/external.
                if !is_solicited_node(&dst_ip) {
                    count(R_DROP_SPOOF_SRC_IP);
                    return TC_ACT_SHOT;
                }
                count(R_PASS_DAD_NS);
                return TC_ACT_OK;
            }
            if (same(&target, &GW_LL) || same(&target, &gw_ula))
                && (is_gw || is_solicited_node(&dst_ip))
            {
                return reply_na(ctx, config, own, eth_src, src_ip);
            }
            if is_node_blocked(&dst_ip) || is_node_blocked(&target) {
                count(R_DROP_NODE_GUARD);
                return TC_ACT_SHOT;
            }
            let prefix = tenant_prefix(config, own);
            if !is_solicited_node(&dst_ip)
                && dst_ip[..8] != prefix[..8]
                && !check_egress(&dst_ip, next_hdr, 0)
            {
                count(R_DROP_EGRESS_DENY);
                return TC_ACT_SHOT;
            }
            count(R_PASS_DAD_NS);
            return TC_ACT_OK;
        }

        // Gateway ICMPv6 Echo Req/Rep allowed.
        if is_gw {
            if icmp_type == ICMPV6_ECHO_REQ || icmp_type == ICMPV6_ECHO_REP {
                count(R_PASS_GW_ECHO);
                return TC_ACT_OK;
            }
            count(R_DROP_GW_PORT);
            return TC_ACT_SHOT;
        }

        // PMTUD Type 2 & other ICMPv6 fall through to node-guard and egress policy.
        if is_node_blocked(&dst_ip) {
            count(R_DROP_NODE_GUARD);
            return TC_ACT_SHOT;
        }
        let prefix = tenant_prefix(config, own);
        if dst_ip[..8] != prefix[..8] && !check_egress(&dst_ip, next_hdr, 0) {
            count(R_DROP_EGRESS_DENY);
            return TC_ACT_SHOT;
        }
        if icmp_type == ICMPV6_PACKET_TOO_BIG {
            count(R_PASS_PMTUD);
        } else {
            count(R_PASS_EGRESS_ALLOW);
        }
        return TC_ACT_OK;
    }

    // Step 2: Non-ICMPv6 (TCP / UDP) anti-spoof & multicast guard.
    if !src_is_guest {
        count(R_DROP_SPOOF_SRC_IP);
        return TC_ACT_SHOT;
    }
    if dst_ip[0] == 0xff {
        count(R_DROP_MULTICAST);
        return TC_ACT_SHOT;
    }

    let Ok(p) = ctx.load::<[u8; 2]>(L4_OFF + 2) else {
        count(R_DROP_MALFORMED);
        return TC_ACT_SHOT;
    };
    let dport = u16::from_be_bytes(p);

    // Step 3: Gateway guard (fe80::1 / tenant ::1 allows DNS :53 only for TCP/UDP).
    if is_gw {
        if dport == 53 {
            count(R_PASS_GW_DNS);
            return TC_ACT_OK;
        }
        count(R_DROP_GW_PORT);
        return TC_ACT_SHOT;
    }

    // Step 4: Cluster node guard.
    if is_node_blocked(&dst_ip) {
        count(R_DROP_NODE_GUARD);
        return TC_ACT_SHOT;
    }

    // Step 5: Same-tenant /64 traffic bypasses external egress; external checks VX_EGRESS6.
    let prefix = tenant_prefix(config, own);
    if dst_ip[..8] != prefix[..8] && !check_egress(&dst_ip, next_hdr, dport) {
        count(R_DROP_EGRESS_DENY);
        return TC_ACT_SHOT;
    }

    // Step 6: Bounded TLV inline TCP SYN MSS clamp (1390 B for Geneve UDP/6082 MTU 1450).
    if next_hdr == NEXT_TCP {
        clamp_tcp_syn_mss(ctx);
    }

    count(R_PASS_EGRESS_ALLOW);
    TC_ACT_OK
}
