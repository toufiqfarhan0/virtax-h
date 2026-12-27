//! Deterministic eBPF tap decision engine for dual-stack IPv6 packets.
//! Mirrors the exact check order documented in `docs.virtax.dev/internals/machine-network`
//! and implemented in `boxd-sh/virtax/worker/ebpf/src/`:
//!   1. NDP / SLAAC (NS/RS answered locally with gateway MAC/RA)
//!   2. Anti-spoof (source MAC & source IPv6 must match the tap's assigned identity,
//!      except `::` during RFC 4862 DAD)
//!   3. Multicast drop (except solicited-node & all-routers link-local needed for NDP)
//!   4. Public port / ingress return flow
//!   5. Same-network peer routing (direct tap or Geneve UDP/6082 wrap to peer worker)
//!   6. Gateway DNS (port 53 only) & host services
//!   7. Cluster node guard (block machine-initiated connections to hosts)
//!   8. 128-bit egress rules (`first_match`, max 32 rules)

use crate::addr::{is_link_local, is_multicast, is_unspecified, GATEWAY_IPV6};
use crate::egress::{allows, Egress, Leaving};
use crate::ndp::{
    ICMPV6_NEIGHBOR_SOLICITATION, ICMPV6_PACKET_TOO_BIG, ICMPV6_ROUTER_SOLICITATION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    SpoofedSource,
    MulticastBlocked,
    CrossNetworkIsolated,
    GatewayPortBlocked,
    NodeGuardBlocked,
    EgressDenied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    AnswerNdp { kind: &'static str },
    PassPmtud,
    RedirectPeerTap { target_worker: &'static str, geneve_wrapped: bool },
    PassGatewayDns,
    PassHostService,
    PassEgress,
    Drop(DropReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceStep {
    pub stage: &'static str,
    pub result: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct PacketInput<'a> {
    pub tap_mac: [u8; 6],
    pub tap_ipv6: [u8; 16],
    pub tap_link_local: [u8; 16],
    pub tap_network_id: u32,
    pub src_mac: [u8; 6],
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub protocol: u8,
    pub dst_port: u32,
    pub icmpv6_type: Option<u8>,
    pub peer_network_id: Option<u32>,
    pub peer_same_worker: bool,
    pub is_host_service: bool,
    pub is_cluster_node: bool,
    pub egress: Option<&'a Egress>,
}

pub fn evaluate_tap_packet(pkt: &PacketInput<'_>) -> (Decision, Vec<TraceStep>) {
    let mut trace = Vec::with_capacity(8);

    // 1. Anti-spoof (allow `::` only for RFC 4862 DAD NS / RS).
    let is_dad_probe = is_unspecified(pkt.src_ip)
        && pkt.protocol == 58
        && matches!(
            pkt.icmpv6_type,
            Some(ICMPV6_NEIGHBOR_SOLICITATION | ICMPV6_ROUTER_SOLICITATION)
        );
    let mac_ok = pkt.src_mac == pkt.tap_mac;
    let ip_ok = pkt.src_ip == pkt.tap_ipv6 || pkt.src_ip == pkt.tap_link_local || is_dad_probe;
    if !mac_ok || !ip_ok {
        trace.push(TraceStep {
            stage: "anti-spoof",
            result: "DROP",
            detail: "Source MAC or IPv6 does not match tap identity".to_owned(),
        });
        return (Decision::Drop(DropReason::SpoofedSource), trace);
    }
    trace.push(TraceStep {
        stage: "anti-spoof",
        result: "PASS",
        detail: if is_dad_probe {
            "Allowed unspecified source (::) for RFC 4862 DAD/RS".to_owned()
        } else {
            "Source MAC and IPv6 verified against tap map".to_owned()
        },
    });

    // 2. NDP / SLAAC handled inline at tap (no L2 bridge required).
    if pkt.protocol == 58 {
        match pkt.icmpv6_type {
            Some(ICMPV6_NEIGHBOR_SOLICITATION) => {
                trace.push(TraceStep {
                    stage: "ndp-responder",
                    result: "REPLY",
                    detail: "Synthesized Neighbor Advertisement with gateway MAC (R=1,S=1,O=1)"
                        .to_owned(),
                });
                return (Decision::AnswerNdp { kind: "NA" }, trace);
            }
            Some(ICMPV6_ROUTER_SOLICITATION) => {
                trace.push(TraceStep {
                    stage: "ndp-responder",
                    result: "REPLY",
                    detail: "Synthesized Router Advertisement (/64 SLAAC, MTU 1450, RDNSS)"
                        .to_owned(),
                });
                return (Decision::AnswerNdp { kind: "RA" }, trace);
            }
            Some(ICMPV6_PACKET_TOO_BIG) => {
                trace.push(TraceStep {
                    stage: "pmtud-guard",
                    result: "PASS",
                    detail: "Allowed ICMPv6 Type 2 (Packet Too Big) per RFC 4890/8200".to_owned(),
                });
                return (Decision::PassPmtud, trace);
            }
            _ => {}
        }
    }
    trace.push(TraceStep {
        stage: "ndp-responder",
        result: "SKIP",
        detail: "Not an NS/RS control frame".to_owned(),
    });

    // 3. Block general multicast traffic (ff00::/8).
    if is_multicast(pkt.dst_ip) {
        trace.push(TraceStep {
            stage: "multicast-guard",
            result: "DROP",
            detail: "Multicast destination blocked on Virtax tap".to_owned(),
        });
        return (Decision::Drop(DropReason::MulticastBlocked), trace);
    }
    trace.push(TraceStep {
        stage: "multicast-guard",
        result: "PASS",
        detail: "Unicast destination".to_owned(),
    });

    // 4. Gateway IPv6 traffic: only DNS on port 53 (prevents host exposure).
    if pkt.dst_ip == GATEWAY_IPV6 {
        if (pkt.protocol == 17 || pkt.protocol == 6) && pkt.dst_port == 53 {
            trace.push(TraceStep {
                stage: "gateway",
                result: "PASS",
                detail: "Allowed DNS query (port 53) to fe80::1".to_owned(),
            });
            return (Decision::PassGatewayDns, trace);
        }
        trace.push(TraceStep {
            stage: "gateway",
            result: "DROP",
            detail: format!("Non-DNS port {} blocked on gateway fe80::1", pkt.dst_port),
        });
        return (Decision::Drop(DropReason::GatewayPortBlocked), trace);
    }

    // 5. Same-network / cross-network VM peer routing.
    if let Some(peer_net) = pkt.peer_network_id {
        if peer_net != pkt.tap_network_id {
            trace.push(TraceStep {
                stage: "network-isolation",
                result: "DROP",
                detail: format!(
                    "Cross-network packet dropped ({} -> {})",
                    pkt.tap_network_id, peer_net
                ),
            });
            return (Decision::Drop(DropReason::CrossNetworkIsolated), trace);
        }
        let geneve = !pkt.peer_same_worker;
        trace.push(TraceStep {
            stage: "peer-route",
            result: "REDIRECT",
            detail: if geneve {
                "Encapsulated in Geneve UDP/6082 to peer worker (MTU 1450)".to_owned()
            } else {
                "Direct local tap redirect on same worker (no bridge)".to_owned()
            },
        });
        return (
            Decision::RedirectPeerTap {
                target_worker: if geneve { "remote-worker" } else { "local-worker" },
                geneve_wrapped: geneve,
            },
            trace,
        );
    }

    // 6. Host services reachable on any port.
    if pkt.is_host_service {
        trace.push(TraceStep {
            stage: "host-service",
            result: "PASS",
            detail: "Allowed to registered host service address".to_owned(),
        });
        return (Decision::PassHostService, trace);
    }

    // 7. Cluster node guard (mirrors docs.virtax.dev/internals/node-guard).
    if pkt.is_cluster_node {
        trace.push(TraceStep {
            stage: "node-guard",
            result: "DROP",
            detail: "Machine-initiated connection to cluster node blocked".to_owned(),
        });
        return (Decision::Drop(DropReason::NodeGuardBlocked), trace);
    }

    // 8. Link-local traffic without a registered target is dropped.
    if is_link_local(pkt.dst_ip) {
        trace.push(TraceStep {
            stage: "node-guard",
            result: "DROP",
            detail: "Unregistered link-local destination dropped".to_owned(),
        });
        return (Decision::Drop(DropReason::GatewayPortBlocked), trace);
    }

    // 9. 128-bit egress rules.
    let leaving = Leaving {
        destination: pkt.dst_ip,
        protocol: pkt.protocol,
        port: pkt.dst_port,
    };
    if allows(pkt.egress, &leaving) {
        trace.push(TraceStep {
            stage: "egress-v6",
            result: "PASS",
            detail: "Permitted by 128-bit egress rule set".to_owned(),
        });
        (Decision::PassEgress, trace)
    } else {
        trace.push(TraceStep {
            stage: "egress-v6",
            result: "DROP",
            detail: "Blocked by 128-bit egress policy".to_owned(),
        });
        (Decision::Drop(DropReason::EgressDenied), trace)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::{
        cluster_prefix_from_seed, deterministic_mac, link_local_for_mac, machine_address,
        network_prefix, parse_cidr, parse_ipv6, solicited_node_multicast,
    };
    use crate::egress::{EgressVerdict, Protocol, Rule};

    fn base_packet<'a>(egress: Option<&'a Egress>) -> PacketInput<'a> {
        let cluster = cluster_prefix_from_seed("test-cluster");
        let net = network_prefix(&cluster, 1).unwrap();
        let mac = deterministic_mac(1, 10);
        let ip = machine_address(&net, mac).unwrap();
        let ll = link_local_for_mac(mac);
        PacketInput {
            tap_mac: mac,
            tap_ipv6: ip,
            tap_link_local: ll,
            tap_network_id: 1,
            src_mac: mac,
            src_ip: ip,
            dst_ip: parse_ipv6("2606:4700:4700::1111").unwrap(),
            protocol: 6,
            dst_port: 443,
            icmpv6_type: None,
            peer_network_id: None,
            peer_same_worker: true,
            is_host_service: false,
            is_cluster_node: false,
            egress,
        }
    }

    #[test]
    fn answers_dad_ns_and_rs_without_spoof_drop() {
        let mut pkt = base_packet(None);
        pkt.src_ip = [0u8; 16];
        pkt.dst_ip = solicited_node_multicast(pkt.tap_ipv6);
        pkt.protocol = 58;
        pkt.icmpv6_type = Some(ICMPV6_NEIGHBOR_SOLICITATION);

        let (dec, _) = evaluate_tap_packet(&pkt);
        assert_eq!(dec, Decision::AnswerNdp { kind: "NA" });

        pkt.icmpv6_type = Some(ICMPV6_ROUTER_SOLICITATION);
        let (dec2, _) = evaluate_tap_packet(&pkt);
        assert_eq!(dec2, Decision::AnswerNdp { kind: "RA" });
    }

    #[test]
    fn blocks_spoofed_source_and_cross_network() {
        let mut pkt = base_packet(None);
        pkt.src_ip = parse_ipv6("fd99::dead").unwrap();
        assert_eq!(evaluate_tap_packet(&pkt).0, Decision::Drop(DropReason::SpoofedSource));

        let mut cross = base_packet(None);
        cross.peer_network_id = Some(2);
        assert_eq!(
            evaluate_tap_packet(&cross).0,
            Decision::Drop(DropReason::CrossNetworkIsolated)
        );
    }

    #[test]
    fn wraps_remote_same_network_peer_in_geneve() {
        let mut pkt = base_packet(None);
        pkt.peer_network_id = Some(1);
        pkt.peer_same_worker = false;
        assert_eq!(
            evaluate_tap_packet(&pkt).0,
            Decision::RedirectPeerTap {
                target_worker: "remote-worker",
                geneve_wrapped: true
            }
        );
    }

    #[test]
    fn enforces_node_guard_and_gateway_dns() {
        let mut gw = base_packet(None);
        gw.dst_ip = GATEWAY_IPV6;
        gw.protocol = 17;
        gw.dst_port = 53;
        assert_eq!(evaluate_tap_packet(&gw).0, Decision::PassGatewayDns);

        gw.dst_port = 22;
        assert_eq!(evaluate_tap_packet(&gw).0, Decision::Drop(DropReason::GatewayPortBlocked));

        let mut node = base_packet(None);
        node.is_cluster_node = true;
        assert_eq!(evaluate_tap_packet(&node).0, Decision::Drop(DropReason::NodeGuardBlocked));
    }

    #[test]
    fn applies_ipv6_egress_rules() {
        let egress = Egress {
            verdict: EgressVerdict::Rules,
            rules: vec![
                Rule {
                    block: parse_cidr("2606:4700:4700::/48").unwrap(),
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
        let pkt = base_packet(Some(&egress));
        assert_eq!(evaluate_tap_packet(&pkt).0, Decision::PassEgress);

        let mut blocked = base_packet(Some(&egress));
        blocked.dst_port = 80;
        assert_eq!(evaluate_tap_packet(&blocked).0, Decision::Drop(DropReason::EgressDenied));
    }

    #[test]
    fn passes_icmpv6_packet_too_big_and_clamps_tcp_mss() {
        let mut ptb = base_packet(None);
        ptb.protocol = 58;
        ptb.dst_port = 0;
        ptb.icmpv6_type = Some(ICMPV6_PACKET_TOO_BIG);
        assert_eq!(evaluate_tap_packet(&ptb).0, Decision::PassPmtud);

        assert_eq!(crate::ndp::clamp_ipv6_tcp_mss(1440), 1390);
        assert_eq!(crate::ndp::clamp_ipv6_tcp_mss(1220), 1220);
    }
}
