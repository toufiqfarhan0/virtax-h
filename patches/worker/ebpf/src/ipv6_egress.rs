// SPDX-License-Identifier: GPL-2.0-only
// Matches upstream boxd-sh/virtax REUSE.toml for worker/ebpf/**.
//! Drop-in IPv6 extension for `boxd-sh/virtax/worker/ebpf/src/egress.rs`.
//! Widens `within(Address, Block)` from 32-bit IPv4 masks to 128-bit IPv6 masks
//! while keeping Virtax's exact `MOST_RULES = 32` verifier-safe bounded loop.

#![allow(dead_code)]

pub const MOST_RULES: usize = 32;
pub const NO_PORT: u32 = u32::MAX;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Block6 {
    pub address: [u8; 16],
    pub mask: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Rule6 {
    pub block: Block6,
    pub protocol: u8,
    pub allow: u8,
    pub first: u16,
    pub last: u16,
    pub _pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Egress6 {
    pub verdict: u8, // 0 = unset (fail closed), 1 = everything, 2 = rules, 3 = none
    pub count: u8,
    pub _pad: [u8; 6],
    pub rules: [Rule6; MOST_RULES],
}

#[inline(always)]
pub fn within6(address: &[u8; 16], block: &Block6) -> bool {
    let mut i = 0usize;
    while i < 16 {
        if (address[i] & block.mask[i]) != (block.address[i] & block.mask[i]) {
            return false;
        }
        i += 1;
    }
    true
}

#[inline(always)]
pub fn first_match6(egress: &Egress6, dst: &[u8; 16], proto: u8, port: u32) -> bool {
    let count = usize::from(egress.count);
    let mut at = 0usize;
    while at < MOST_RULES && at < count {
        let rule = &egress.rules[at];
        let proto_ok = rule.protocol == 0 || rule.protocol == proto;
        let port_ok = (rule.first == 0 && rule.last == u16::MAX)
            || (port != NO_PORT && u32::from(rule.first) <= port && port <= u32::from(rule.last));
        if within6(dst, &rule.block) && proto_ok && port_ok {
            return rule.allow != 0;
        }
        at += 1;
    }
    true
}
