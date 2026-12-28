// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 AND LicenseRef-Virtax-Small-Company-Exception
// Target upstream path (control/bin/src/network.rs) follows Virtax Core licensing in REUSE.toml.
//! Drop-in IPv6 block parsing for `boxd-sh/virtax/control/bin/src/network.rs`.
//! Currently `network.rs::block_of` accepts only `std::net::Ipv4Addr` (32-bit).
//! This module adds 128-bit `block_of_v6` and `within_addresses_v6`.

use std::net::Ipv6Addr;

/// Parses an IPv6 CIDR block as its masked network address (`u128`) and prefix length.
pub fn block_of_v6(block: &str) -> Option<(u128, u8)> {
    let (addr_str, prefix_str) = block.split_once('/')?;
    let addr: Ipv6Addr = addr_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 128 {
        return None;
    }
    let mask = if prefix == 0 {
        0u128
    } else {
        u128::MAX << (128 - prefix)
    };
    Some((u128::from(addr) & mask, prefix))
}

/// Checks whether a tenant `/64` (or narrower) block fits inside the cluster IPv6 prefix.
pub fn within_addresses_v6(range: &str, cluster_prefix: &str) -> bool {
    let (Some((range_net, range_len)), Some((cluster_net, cluster_len))) =
        (block_of_v6(range), block_of_v6(cluster_prefix))
    else {
        return false;
    };
    if range_len < cluster_len {
        return false;
    }
    let cluster_mask = if cluster_len == 0 {
        0u128
    } else {
        u128::MAX << (128 - cluster_len)
    };
    (range_net & cluster_mask) == cluster_net
}
