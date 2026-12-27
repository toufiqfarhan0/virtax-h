//! ICMPv6 Neighbor Discovery (RFC 4861) and SLAAC Router Advertisement builder —
//! direct IPv6 replacement for Virtax's `worker/ebpf/src/arp.rs` and `dhcp.rs`.

use crate::addr::{Ipv6Block, VIRTAX_IPV6_MTU};

pub const ICMPV6_PACKET_TOO_BIG: u8 = 2;
pub const ICMPV6_ROUTER_SOLICITATION: u8 = 133;
pub const ICMPV6_ROUTER_ADVERTISEMENT: u8 = 134;
pub const ICMPV6_NEIGHBOR_SOLICITATION: u8 = 135;
pub const ICMPV6_NEIGHBOR_ADVERTISEMENT: u8 = 136;
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_ECHO_REPLY: u8 = 129;

/// TCP MSS ceiling for IPv6 over Virtax's Geneve UDP/6082 overlay:
/// `VIRTAX_IPV6_MTU (1450) - IPv6 header (40) - TCP header (20) = 1390`.
pub const IPV6_TCP_MSS_CLAMP: u16 = VIRTAX_IPV6_MTU - 40 - 20;

/// Clamps an offered IPv6 TCP SYN/SYN-ACK MSS option so segments fit inside
/// the Geneve-encapsulated MTU without triggering silent drops.
pub const fn clamp_ipv6_tcp_mss(offered_mss: u16) -> u16 {
    if offered_mss > IPV6_TCP_MSS_CLAMP {
        IPV6_TCP_MSS_CLAMP
    } else {
        offered_mss
    }
}

pub const OPT_SOURCE_LINK_LAYER: u8 = 1;
pub const OPT_TARGET_LINK_LAYER: u8 = 2;
pub const OPT_PREFIX_INFO: u8 = 3;
pub const OPT_MTU: u8 = 5;
pub const OPT_RDNSS: u8 = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icmpv6Kind {
    RouterSolicitation,
    RouterAdvertisement,
    NeighborSolicitation,
    NeighborAdvertisement,
    EchoRequest,
    EchoReply,
    Other(u8),
}

pub fn classify_icmpv6(icmp_type: u8) -> Icmpv6Kind {
    match icmp_type {
        ICMPV6_ROUTER_SOLICITATION => Icmpv6Kind::RouterSolicitation,
        ICMPV6_ROUTER_ADVERTISEMENT => Icmpv6Kind::RouterAdvertisement,
        ICMPV6_NEIGHBOR_SOLICITATION => Icmpv6Kind::NeighborSolicitation,
        ICMPV6_NEIGHBOR_ADVERTISEMENT => Icmpv6Kind::NeighborAdvertisement,
        ICMPV6_ECHO_REQUEST => Icmpv6Kind::EchoRequest,
        ICMPV6_ECHO_REPLY => Icmpv6Kind::EchoReply,
        other => Icmpv6Kind::Other(other),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborAdvertisement {
    pub target: [u8; 16],
    pub target_mac: [u8; 6],
    pub solicited: bool,
    pub override_flag: bool,
    pub router_flag: bool,
    pub raw_icmpv6: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterAdvertisement {
    pub prefix: Ipv6Block,
    pub dns_server: [u8; 16],
    pub gateway_mac: [u8; 6],
    pub mtu: u16,
    pub router_lifetime_secs: u16,
    pub raw_icmpv6: Vec<u8>,
}

/// Computes the RFC 4443 / RFC 8200 ICMPv6 checksum over the IPv6 pseudo-header and payload.
pub fn icmpv6_checksum(src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    for chunk in src.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let len = payload.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    sum += 58u32; // Next Header = ICMPv6

    let mut i = 0;
    while i + 1 < payload.len() {
        let word = u16::from_be_bytes([payload[i], payload[i + 1]]);
        sum += u32::from(word);
        i += 2;
    }
    if i < payload.len() {
        sum += u32::from(u16::from_be_bytes([payload[i], 0]));
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an ICMPv6 Neighbor Advertisement answering any guest NS with the gateway's MAC
/// (matching Virtax's no-bridge eBPF ARP design in `worker/ebpf/src/arp.rs`).
pub fn build_neighbor_advertisement(
    src_gateway: [u8; 16],
    dst_guest: [u8; 16],
    target: [u8; 16],
    gateway_mac: [u8; 6],
) -> NeighborAdvertisement {
    let mut buf = Vec::with_capacity(32);
    buf.push(ICMPV6_NEIGHBOR_ADVERTISEMENT);
    buf.push(0); // code
    buf.extend_from_slice(&[0, 0]); // checksum placeholder

    // Flags: R=1 (router), S=1 (solicited), O=1 (override)
    let flags: u32 = 0xe000_0000;
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&target);

    // Target Link-Layer Address option (type=2, len=1 in units of 8 octets)
    buf.push(OPT_TARGET_LINK_LAYER);
    buf.push(1);
    buf.extend_from_slice(&gateway_mac);

    let csum = icmpv6_checksum(src_gateway, dst_guest, &buf);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());

    NeighborAdvertisement {
        target,
        target_mac: gateway_mac,
        solicited: true,
        override_flag: true,
        router_flag: true,
        raw_icmpv6: buf,
    }
}

/// Builds an ICMPv6 Router Advertisement advertising the tenant `/64` prefix (SLAAC + on-link off,
/// matching Virtax's routed `/128` model), MTU 1450 (Geneve-safe), and RDNSS DNS server.
pub fn build_router_advertisement(
    gateway_ll: [u8; 16],
    dst_guest: [u8; 16],
    prefix: Ipv6Block,
    dns_server: [u8; 16],
    gateway_mac: [u8; 6],
) -> RouterAdvertisement {
    let mut buf = Vec::with_capacity(88);
    let router_lifetime_secs: u16 = 1800;

    buf.push(ICMPV6_ROUTER_ADVERTISEMENT);
    buf.push(0); // code
    buf.extend_from_slice(&[0, 0]); // checksum placeholder
    buf.push(64); // cur hop limit
    buf.push(0); // M=0, O=0 (SLAAC stateless)
    buf.extend_from_slice(&router_lifetime_secs.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes()); // reachable time
    buf.extend_from_slice(&0u32.to_be_bytes()); // retrans timer

    // Option 1: Source Link-Layer Address (8 bytes)
    buf.push(OPT_SOURCE_LINK_LAYER);
    buf.push(1);
    buf.extend_from_slice(&gateway_mac);

    // Option 5: MTU (8 bytes)
    buf.push(OPT_MTU);
    buf.push(1);
    buf.extend_from_slice(&[0, 0]); // reserved
    buf.extend_from_slice(&u32::from(VIRTAX_IPV6_MTU).to_be_bytes());

    // Option 3: Prefix Information (32 bytes)
    buf.push(OPT_PREFIX_INFO);
    buf.push(4); // length in 8-octet units
    buf.push(prefix.prefix_len);
    buf.push(0x40); // A=1 (autonomous SLAAC), L=0 (routed via gateway, no L2 bridge!)
    buf.extend_from_slice(&86_400u32.to_be_bytes()); // valid lifetime
    buf.extend_from_slice(&14_400u32.to_be_bytes()); // preferred lifetime
    buf.extend_from_slice(&0u32.to_be_bytes()); // reserved
    buf.extend_from_slice(&prefix.address);

    // Option 25: Recursive DNS Server (24 bytes)
    buf.push(OPT_RDNSS);
    buf.push(3); // length in 8-octet units
    buf.extend_from_slice(&[0, 0]); // reserved
    buf.extend_from_slice(&1800u32.to_be_bytes()); // lifetime
    buf.extend_from_slice(&dns_server);

    let csum = icmpv6_checksum(gateway_ll, dst_guest, &buf);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());

    RouterAdvertisement {
        prefix,
        dns_server,
        gateway_mac,
        mtu: VIRTAX_IPV6_MTU,
        router_lifetime_secs,
        raw_icmpv6: buf,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::{parse_cidr, parse_ipv6, GATEWAY_IPV6};

    #[test]
    fn na_and_ra_checksums_verify_to_zero() {
        let guest = parse_ipv6("fe80::76:ff:fe00:2a").unwrap();
        let target = parse_ipv6("fd12:3456:789a:1::1").unwrap();
        let gw_mac = [0x02, 0x76, 0x00, 0x00, 0x00, 0x01];

        let na = build_neighbor_advertisement(GATEWAY_IPV6, guest, target, gw_mac);
        assert_eq!(na.raw_icmpv6.len(), 32);
        assert_eq!(na.raw_icmpv6[0], ICMPV6_NEIGHBOR_ADVERTISEMENT);
        assert_eq!(na.raw_icmpv6[4], 0xe0); // R+S+O flags
        assert_eq!(icmpv6_checksum(GATEWAY_IPV6, guest, &na.raw_icmpv6), 0);

        let prefix = parse_cidr("fd12:3456:789a:1::/64").unwrap();
        let ra = build_router_advertisement(GATEWAY_IPV6, guest, prefix, GATEWAY_IPV6, gw_mac);
        assert_eq!(ra.raw_icmpv6.len(), 88);
        assert_eq!(ra.raw_icmpv6[0], ICMPV6_ROUTER_ADVERTISEMENT);
        assert_eq!(ra.mtu, VIRTAX_IPV6_MTU);
        assert_eq!(icmpv6_checksum(GATEWAY_IPV6, guest, &ra.raw_icmpv6), 0);
    }
}
