//! IPv6 addressing, CIDR parsing, RFC 4193 ULA generation, EUI-64,
//! and Virtax dual-stack tap addressing helpers.

use core::fmt;

/// Default MTU matching Virtax's underlay (1500) minus Geneve UDP/6082 overhead (50 bytes).
/// RFC 8200 mandates IPv6 MTU >= 1280; 1450 satisfies both IPv6 and Geneve.
pub const VIRTAX_IPV6_MTU: u16 = 1450;

/// Maximum egress rules per net device, matching `worker/network/maps` (`MOST_RULES = 32`).
pub const MAX_RULES: usize = 32;

/// Well-known Virtax IPv6 gateway link-local address (analogous to 10.64.0.1 on every tap).
pub const GATEWAY_IPV6: [u8; 16] = [
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
];

/// Default ULA prefix base (RFC 4193: fd00::/8).
pub const CLUSTER_ULA_PREFIX: u8 = 0xfd;

/// Link-local prefix (RFC 4291: fe80::/10).
pub const LINK_LOCAL_PREFIX: [u8; 2] = [0xfe, 0x80];

/// A 128-bit IPv6 address with prefix length / mask — the IPv6 counterpart to
/// `virtax_network_maps::Block { address: [u8; 4], mask: [u8; 4] }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Block {
    pub address: [u8; 16],
    pub mask: [u8; 16],
    pub prefix_len: u8,
}

impl Ipv6Block {
    pub fn from_prefix(address: [u8; 16], prefix_len: u8) -> Option<Self> {
        if prefix_len > 128 {
            return None;
        }
        let mask = prefix_mask(prefix_len);
        let network = apply_mask(address, mask);
        Some(Self {
            address: network,
            mask,
            prefix_len,
        })
    }

    pub fn contains(&self, candidate: [u8; 16]) -> bool {
        apply_mask(candidate, self.mask) == self.address
    }

    pub fn is_within(&self, outer: &Ipv6Block) -> bool {
        self.prefix_len >= outer.prefix_len && outer.contains(self.address)
    }

    pub fn is_reserved_gateway_or_unspecified(&self) -> bool {
        is_unspecified(self.address) || self.address == GATEWAY_IPV6
    }

    pub fn format_cidr(&self) -> String {
        format!("{}/{}", format_ipv6(self.address), self.prefix_len)
    }
}

impl fmt::Display for Ipv6Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.format_cidr())
    }
}

pub fn prefix_mask(prefix_len: u8) -> [u8; 16] {
    let mut mask = [0u8; 16];
    let full = (prefix_len / 8) as usize;
    let rem = prefix_len % 8;
    for byte in mask.iter_mut().take(full.min(16)) {
        *byte = 0xff;
    }
    if full < 16 && rem > 0 {
        mask[full] = 0xffu8 << (8 - rem);
    }
    mask
}

pub fn apply_mask(addr: [u8; 16], mask: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = addr[i] & mask[i];
    }
    out
}

pub fn is_unspecified(addr: [u8; 16]) -> bool {
    addr == [0u8; 16]
}

pub fn is_loopback(addr: [u8; 16]) -> bool {
    addr[..15].iter().all(|&b| b == 0) && addr[15] == 1
}

pub fn is_multicast(addr: [u8; 16]) -> bool {
    addr[0] == 0xff
}

pub fn is_link_local(addr: [u8; 16]) -> bool {
    addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80
}

pub fn is_ula(addr: [u8; 16]) -> bool {
    (addr[0] & 0xfe) == 0xfc
}

/// Derives an RFC 4193 locally assigned `/48` ULA cluster prefix from any seed string
/// (using FNV-1a 64-bit, matching `worker/storage/src/engine/format.rs` style with zero external deps).
pub fn cluster_prefix_from_seed(seed: &str) -> Ipv6Block {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let bytes = hash.to_be_bytes();
    let mut addr = [0u8; 16];
    addr[0] = CLUSTER_ULA_PREFIX;
    addr[1] = bytes[0];
    addr[2] = bytes[1];
    addr[3] = bytes[2];
    addr[4] = bytes[3];
    addr[5] = bytes[4];
    Ipv6Block::from_prefix(addr, 48).expect("48 <= 128")
}

/// Carves a `/64` tenant/network prefix out of a `/48` cluster ULA prefix.
pub fn network_prefix(cluster: &Ipv6Block, network_index: u16) -> Option<Ipv6Block> {
    if cluster.prefix_len > 48 {
        return None;
    }
    let mut addr = cluster.address;
    let idx = network_index.to_be_bytes();
    addr[6] = idx[0];
    addr[7] = idx[1];
    Ipv6Block::from_prefix(addr, 64)
}

/// Generates a deterministic locally administered unicast MAC for a machine net,
/// preserving Virtax's `02:xx:...` convention across dual-stack taps.
pub fn deterministic_mac(network_index: u16, machine_index: u32) -> [u8; 6] {
    let n = network_index.to_be_bytes();
    let m = machine_index.to_be_bytes();
    [0x02, 0x76, n[0] ^ m[0], n[1] ^ m[1], m[2], m[3]]
}

/// Computes the modified EUI-64 interface identifier from a 6-byte MAC (RFC 4291 Appendix A).
pub fn eui64_interface_id(mac: [u8; 6]) -> [u8; 8] {
    [
        mac[0] ^ 0x02, // flip universal/local bit
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ]
}

/// Derives a machine's `/128` link-local address (`fe80::...`) from its MAC.
pub fn link_local_for_mac(mac: [u8; 6]) -> [u8; 16] {
    let iid = eui64_interface_id(mac);
    let mut addr = [0u8; 16];
    addr[0] = LINK_LOCAL_PREFIX[0];
    addr[1] = LINK_LOCAL_PREFIX[1];
    addr[8..16].copy_from_slice(&iid);
    addr
}

/// Assigns a machine's `/128` ULA address inside a `/64` network prefix using its MAC EUI-64
/// (or a host ID >= 2 if desired; host ID 0 is subnet-router anycast, 1 is gateway).
pub fn machine_address(network: &Ipv6Block, mac: [u8; 6]) -> Option<[u8; 16]> {
    if network.prefix_len != 64 {
        return None;
    }
    let iid = eui64_interface_id(mac);
    let mut addr = network.address;
    addr[8..16].copy_from_slice(&iid);
    Some(addr)
}

/// RFC 4291 solicited-node multicast address (`ff02::1:ffXX:XXXX`).
pub fn solicited_node_multicast(target: [u8; 16]) -> [u8; 16] {
    [
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff, target[13], target[14], target[15],
    ]
}

/// RFC 2464 multicast Ethernet MAC (`33:33:ff:XX:XX:XX`) for an IPv6 multicast destination.
pub fn solicited_node_mac(multicast_addr: [u8; 16]) -> [u8; 6] {
    [
        0x33,
        0x33,
        multicast_addr[12],
        multicast_addr[13],
        multicast_addr[14],
        multicast_addr[15],
    ]
}

/// Parses a standard IPv6 literal (supports `::` compression, rejects invalid groups).
pub fn parse_ipv6(input: &str) -> Option<[u8; 16]> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    let mut parts = s.split("::");
    let head_str = parts.next()?;
    let tail_str = parts.next();
    if parts.next().is_some() {
        return None; // more than one `::`
    }

    let head = parse_groups(head_str)?;
    let tail = match tail_str {
        Some(t) => parse_groups(t)?,
        None => Vec::new(),
    };

    if tail_str.is_some() {
        if head.len() + tail.len() >= 8 {
            return None;
        }
        let mut groups = [0u16; 8];
        for (i, &g) in head.iter().enumerate() {
            groups[i] = g;
        }
        let start = 8 - tail.len();
        for (i, &g) in tail.iter().enumerate() {
            groups[start + i] = g;
        }
        Some(groups_to_bytes(groups))
    } else {
        if head.len() != 8 {
            return None;
        }
        let mut groups = [0u16; 8];
        groups.copy_from_slice(&head);
        Some(groups_to_bytes(groups))
    }
}

fn parse_groups(s: &str) -> Option<Vec<u16>> {
    if s.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for piece in s.split(':') {
        if piece.is_empty() || piece.len() > 4 {
            return None;
        }
        let val = u16::from_str_radix(piece, 16).ok()?;
        out.push(val);
    }
    Some(out)
}

fn groups_to_bytes(groups: [u16; 8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, g) in groups.iter().enumerate() {
        let be = g.to_be_bytes();
        out[i * 2] = be[0];
        out[i * 2 + 1] = be[1];
    }
    out
}

/// Parses CIDR notation (`fd12:3456:789a::/48`).
pub fn parse_cidr(input: &str) -> Option<Ipv6Block> {
    let (addr_str, len_str) = input.trim().split_once('/')?;
    if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix_len: u8 = len_str.parse().ok()?;
    let addr = parse_ipv6(addr_str)?;
    Ipv6Block::from_prefix(addr, prefix_len)
}

/// Formats an IPv6 address in canonical RFC 5952 compressed lowercase form.
pub fn format_ipv6(addr: [u8; 16]) -> String {
    let mut groups = [0u16; 8];
    for i in 0..8 {
        groups[i] = u16::from_be_bytes([addr[i * 2], addr[i * 2 + 1]]);
    }

    // Find longest run of zeros (length >= 2).
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;

    for (i, &g) in groups.iter().enumerate() {
        if g == 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
            if cur_len > best_len {
                best_len = cur_len;
                best_start = cur_start;
            }
        } else {
            cur_len = 0;
        }
    }

    if best_len < 2 {
        return groups
            .iter()
            .map(|g| format!("{g:x}"))
            .collect::<Vec<_>>()
            .join(":");
    }

    let left = groups[..best_start]
        .iter()
        .map(|g| format!("{g:x}"))
        .collect::<Vec<_>>()
        .join(":");
    let right = groups[best_start + best_len..]
        .iter()
        .map(|g| format!("{g:x}"))
        .collect::<Vec<_>>()
        .join(":");

    format!("{left}::{right}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_rfc5952() {
        let cases = [
            ("::", "::"),
            ("::1", "::1"),
            ("fe80:0000:0000:0000:0000:0000:0000:0001", "fe80::1"),
            ("2001:0db8:0000:0001:0000:0000:0000:0001", "2001:db8:0:1::1"),
            ("fd00:0:0:1::10", "fd00:0:0:1::10"),
            ("fd00::1:0:0:10", "fd00::1:0:0:10"),
        ];
        for (input, expected) in cases {
            let parsed = parse_ipv6(input).expect("valid ipv6");
            assert_eq!(format_ipv6(parsed), expected);
        }
    }

    #[test]
    fn rejects_invalid_ipv6_and_cidr() {
        assert!(parse_ipv6("2001::db8::1").is_none());
        assert!(parse_ipv6("1:2:3:4:5:6:7").is_none());
        assert!(parse_ipv6("gggg::1").is_none());
        assert!(parse_cidr("fd00::/129").is_none());
        assert!(parse_cidr("fd00::/-1").is_none());
        assert!(parse_cidr("fd00::").is_none());
    }

    #[test]
    fn derives_deterministic_ula_network_and_eui64() {
        let cluster = cluster_prefix_from_seed("virtax-prod-eu");
        assert!(is_ula(cluster.address));
        assert_eq!(cluster.prefix_len, 48);

        let net = network_prefix(&cluster, 7).expect("net prefix");
        assert_eq!(net.prefix_len, 64);
        assert!(net.is_within(&cluster));

        let mac = deterministic_mac(7, 42);
        let addr = machine_address(&net, mac).expect("machine addr");
        assert!(net.contains(addr));
        assert_eq!(mac[0] & 0x02, 0x02); // locally administered
        assert_eq!(mac[0] & 0x01, 0x00); // unicast

        let ll = link_local_for_mac(mac);
        assert!(is_link_local(ll));
        assert_eq!(&ll[8..16], &addr[8..16]);
    }

    #[test]
    fn solicited_node_mapping_matches_rfc4291() {
        let target = parse_ipv6("fd12:3456:789a:1::ab:cdef").unwrap();
        let snm = solicited_node_multicast(target);
        assert_eq!(format_ipv6(snm), "ff02::1:ffab:cdef");
        assert_eq!(solicited_node_mac(snm), [0x33, 0x33, 0xff, 0xab, 0xcd, 0xef]);
    }
}
