pub mod addr;
pub mod egress;
pub mod ndp;
pub mod packet;

pub use addr::{
    CLUSTER_ULA_PREFIX, GATEWAY_IPV6, LINK_LOCAL_PREFIX, MAX_RULES, VIRTAX_IPV6_MTU,
    cluster_prefix_from_seed, deterministic_mac, eui64_interface_id, format_ipv6, link_local_for_mac,
    machine_address, network_prefix, parse_cidr, parse_ipv6, solicited_node_multicast,
    solicited_node_mac, Ipv6Block,
};
pub use egress::{allows, Egress, EgressVerdict, Leaving, Protocol, Rule};
pub use ndp::{
    build_neighbor_advertisement, build_router_advertisement, clamp_ipv6_tcp_mss, classify_icmpv6,
    Icmpv6Kind, NeighborAdvertisement, RouterAdvertisement, ICMPV6_PACKET_TOO_BIG,
    IPV6_TCP_MSS_CLAMP,
};
pub use packet::{
    evaluate_tap_packet, Decision, DropReason, PacketInput, TraceStep,
};
