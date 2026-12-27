//! 128-bit IPv6 egress rule evaluation — direct counterpart to
//! `boxd-sh/virtax/worker/ebpf/src/egress.rs` (`first_match`, `MAX_RULES = 32`).

use crate::addr::{Ipv6Block, MAX_RULES};

pub const NO_PORT: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Protocol {
    Any = 0,
    Tcp = 6,
    Udp = 17,
    Icmpv6 = 58,
}

impl Protocol {
    pub fn from_number(num: u8) -> Self {
        match num {
            6 => Self::Tcp,
            17 => Self::Udp,
            58 => Self::Icmpv6,
            _ => Self::Any,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressVerdict {
    /// Fail-closed while rules are unset (matches Virtax `egress.rs`).
    Unset,
    Everything,
    Rules,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub block: Ipv6Block,
    pub protocol: Protocol,
    pub first_port: u16,
    pub last_port: u16,
    pub allow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Egress {
    pub verdict: EgressVerdict,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaving {
    pub destination: [u8; 16],
    pub protocol: u8,
    pub port: u32,
}

/// Evaluates whether an outbound IPv6 packet is permitted.
/// Preserves Virtax's exact semantics:
/// - `None` or `Unset` fails closed (returns `false`)
/// - `Everything` returns `true`
/// - `Rules` evaluates first-match up to `MAX_RULES` (32); unmatched falls through to `true`
///   (callers using allowlists must end with a `deny ::/0` catch-all — just like IPv4 `0.0.0.0/0`!).
pub fn allows(egress: Option<&Egress>, leaving: &Leaving) -> bool {
    let Some(egress) = egress else {
        return false;
    };
    match egress.verdict {
        EgressVerdict::Everything => true,
        EgressVerdict::Rules => first_match(egress, leaving),
        EgressVerdict::Unset | EgressVerdict::None => false,
    }
}

fn first_match(egress: &Egress, leaving: &Leaving) -> bool {
    for rule in egress.rules.iter().take(MAX_RULES) {
        if rule_matches(rule, leaving) {
            return rule.allow;
        }
    }
    true
}

pub fn rule_matches(rule: &Rule, leaving: &Leaving) -> bool {
    if !rule.block.contains(leaving.destination) {
        return false;
    }
    let proto_ok = rule.protocol == Protocol::Any || (rule.protocol as u8) == leaving.protocol;
    if !proto_ok {
        return false;
    }
    if rule.first_port == 0 && rule.last_port == u16::MAX {
        return true;
    }
    leaving.port != NO_PORT
        && u32::from(rule.first_port) <= leaving.port
        && leaving.port <= u32::from(rule.last_port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::{parse_cidr, parse_ipv6};

    #[test]
    fn fails_closed_when_egress_missing_or_denied() {
        let leaving = Leaving {
            destination: parse_ipv6("2606:4700:4700::1111").unwrap(),
            protocol: 17,
            port: 53,
        };
        assert!(!allows(None, &leaving));
        let none_egress = Egress {
            verdict: EgressVerdict::None,
            rules: vec![],
        };
        assert!(!allows(Some(&none_egress), &leaving));
    }

    #[test]
    fn first_match_allowlist_with_catchall_deny() {
        let egress = Egress {
            verdict: EgressVerdict::Rules,
            rules: vec![
                Rule {
                    block: parse_cidr("2001:db8:cafe::/48").unwrap(),
                    protocol: Protocol::Tcp,
                    first_port: 443,
                    last_port: 443,
                    allow: true,
                },
                Rule {
                    block: parse_cidr("::/0").unwrap(),
                    protocol: Protocol::Any,
                    first_port: 0,
                    last_port: u16::MAX,
                    allow: false,
                },
            ],
        };

        let allowed = Leaving {
            destination: parse_ipv6("2001:db8:cafe::99").unwrap(),
            protocol: 6,
            port: 443,
        };
        let wrong_port = Leaving {
            destination: parse_ipv6("2001:db8:cafe::99").unwrap(),
            protocol: 6,
            port: 80,
        };
        let other_host = Leaving {
            destination: parse_ipv6("2606:4700:4700::1111").unwrap(),
            protocol: 6,
            port: 443,
        };
        assert!(allows(Some(&egress), &allowed));
        assert!(!allows(Some(&egress), &wrong_port));
        assert!(!allows(Some(&egress), &other_host));
    }

    #[test]
    fn respects_max_rules_limit() {
        let mut rules = Vec::new();
        for i in 0..MAX_RULES {
            let block = parse_cidr(&format!("2001:db8:{i:x}::/48")).unwrap();
            rules.push(Rule {
                block,
                protocol: Protocol::Any,
                first_port: 0,
                last_port: u16::MAX,
                allow: true,
            });
        }
        // Rule #33 exceeds MAX_RULES and must not fire.
        rules.push(Rule {
            block: parse_cidr("::/0").unwrap(),
            protocol: Protocol::Any,
            first_port: 0,
            last_port: u16::MAX,
            allow: false,
        });
        let egress = Egress {
            verdict: EgressVerdict::Rules,
            rules,
        };
        let external = Leaving {
            destination: parse_ipv6("2606:4700:4700::1111").unwrap(),
            protocol: 6,
            port: 443,
        };
        assert!(allows(Some(&egress), &external));
    }
}
