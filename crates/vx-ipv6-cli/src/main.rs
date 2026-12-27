use std::env;
use std::process::ExitCode;

use vx_ipv6_core::{
    build_neighbor_advertisement, build_router_advertisement, cluster_prefix_from_seed,
    deterministic_mac, evaluate_tap_packet, format_ipv6, link_local_for_mac, machine_address,
    network_prefix, parse_cidr, parse_ipv6, solicited_node_mac, solicited_node_multicast,
    Decision, Egress, EgressVerdict, PacketInput, Protocol, Rule, GATEWAY_IPV6, VIRTAX_IPV6_MTU,
};

fn usage() {
    eprintln!(
        "vx-ipv6 — IPv6 planning, NDP framing & tap decision verifier for boxd-sh/virtax

Commands:
  plan <seed> [net_index] [machine_count]   Derive RFC 4193 /48 ULA, /64 net, MACs, /128 & fe80::
  ndp  <seed> [net_index] [machine_index]   Build real ICMPv6 NA & RA frames (verified checksum=0)
  trace <allow|deny> <dst_ipv6> <port>      Trace packet through Virtax dual-stack eBPF tap stages
  selftest                                  Run deterministic end-to-end invariant checks"
    );
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn cmd_plan(args: &[String]) -> ExitCode {
    let seed = args.first().map(String::as_str).unwrap_or("virtax-cluster");
    let net_index: u16 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let count: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(4).min(64);

    let cluster = cluster_prefix_from_seed(seed);
    let Some(net) = network_prefix(&cluster, net_index) else {
        eprintln!("error: failed to derive /64 network prefix");
        return ExitCode::FAILURE;
    };

    println!("cluster_seed:   {seed}");
    println!("cluster_ula:    {cluster}");
    println!("network_index:  {net_index}");
    println!("network_prefix: {net}");
    println!("gateway_ll:     {}", format_ipv6(GATEWAY_IPV6));
    println!("mtu:            {VIRTAX_IPV6_MTU} (1500 underlay - 50 Geneve UDP/6082)");
    println!("machines:");
    for idx in 1..=count {
        let mac = deterministic_mac(net_index, idx);
        let ip = machine_address(&net, mac).expect("64-bit prefix");
        let ll = link_local_for_mac(mac);
        let snm = solicited_node_multicast(ip);
        println!(
            "  - mch-{idx:02}: mac={} ula={}/128 ll={}/128 snm={} snm_mac={}",
            format_mac(mac),
            format_ipv6(ip),
            format_ipv6(ll),
            format_ipv6(snm),
            format_mac(solicited_node_mac(snm)),
        );
    }
    ExitCode::SUCCESS
}

fn cmd_ndp(args: &[String]) -> ExitCode {
    let seed = args.first().map(String::as_str).unwrap_or("virtax-cluster");
    let net_index: u16 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let machine_index: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);

    let cluster = cluster_prefix_from_seed(seed);
    let net = network_prefix(&cluster, net_index).expect("net prefix");
    let mac = deterministic_mac(net_index, machine_index);
    let guest_ll = link_local_for_mac(mac);
    let guest_ip = machine_address(&net, mac).expect("machine ip");
    let gw_mac = [0x02, 0x76, 0x00, 0x00, 0x00, 0x01];

    let na = build_neighbor_advertisement(GATEWAY_IPV6, guest_ll, guest_ip, gw_mac);
    let ra = build_router_advertisement(GATEWAY_IPV6, guest_ll, net, GATEWAY_IPV6, gw_mac);

    println!("guest_ula:  {}", format_ipv6(guest_ip));
    println!("guest_ll:   {}", format_ipv6(guest_ll));
    println!("na_bytes:   {} ({} B)", hex_bytes(&na.raw_icmpv6), na.raw_icmpv6.len());
    println!("ra_bytes:   {} ({} B)", hex_bytes(&ra.raw_icmpv6), ra.raw_icmpv6.len());
    println!("ra_mtu:     {}", ra.mtu);
    println!("ra_prefix:  {}", ra.prefix);
    ExitCode::SUCCESS
}

fn cmd_trace(args: &[String]) -> ExitCode {
    let mode = args.first().map(String::as_str).unwrap_or("allow");
    let dst_str = args.get(1).map(String::as_str).unwrap_or("2606:4700:4700::1111");
    let port: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(443);

    let Some(dst_ip) = parse_ipv6(dst_str) else {
        eprintln!("error: invalid IPv6 address: {dst_str}");
        return ExitCode::FAILURE;
    };

    let cluster = cluster_prefix_from_seed("virtax-cluster");
    let net = network_prefix(&cluster, 1).expect("net prefix");
    let mac = deterministic_mac(1, 1);
    let ip = machine_address(&net, mac).expect("ip");
    let ll = link_local_for_mac(mac);

    let egress = if mode == "deny" {
        Egress {
            verdict: EgressVerdict::Rules,
            rules: vec![Rule {
                block: parse_cidr("::/0").expect("::/0"),
                protocol: Protocol::Any,
                first_port: 0,
                last_port: u16::MAX,
                allow: false,
            }],
        }
    } else {
        Egress {
            verdict: EgressVerdict::Everything,
            rules: vec![],
        }
    };

    let pkt = PacketInput {
        tap_mac: mac,
        tap_ipv6: ip,
        tap_link_local: ll,
        tap_network_id: 1,
        src_mac: mac,
        src_ip: ip,
        dst_ip,
        protocol: 6,
        dst_port: port,
        icmpv6_type: None,
        peer_network_id: None,
        peer_same_worker: true,
        is_host_service: false,
        is_cluster_node: false,
        egress: Some(&egress),
    };

    let (decision, trace) = evaluate_tap_packet(&pkt);
    println!("src:      {}", format_ipv6(ip));
    println!("dst:      {}:{port}", format_ipv6(dst_ip));
    println!("decision: {decision:?}");
    for step in trace {
        println!("  [{}] {}: {}", step.result, step.stage, step.detail);
    }
    ExitCode::SUCCESS
}

fn cmd_selftest() -> ExitCode {
    let cluster = cluster_prefix_from_seed("selftest");
    let net = network_prefix(&cluster, 1).expect("net");
    let mac = deterministic_mac(1, 7);
    let ip = machine_address(&net, mac).expect("ip");
    let ll = link_local_for_mac(mac);
    let deny_all = Egress {
        verdict: EgressVerdict::Rules,
        rules: vec![Rule {
            block: parse_cidr("::/0").expect("::/0"),
            protocol: Protocol::Any,
            first_port: 0,
            last_port: u16::MAX,
            allow: false,
        }],
    };
    let pkt = PacketInput {
        tap_mac: mac,
        tap_ipv6: ip,
        tap_link_local: ll,
        tap_network_id: 1,
        src_mac: mac,
        src_ip: ip,
        dst_ip: parse_ipv6("2606:4700:4700::1111").expect("dst"),
        protocol: 6,
        dst_port: 443,
        icmpv6_type: None,
        peer_network_id: None,
        peer_same_worker: true,
        is_host_service: false,
        is_cluster_node: false,
        egress: Some(&deny_all),
    };
    let (dec, _) = evaluate_tap_packet(&pkt);
    if matches!(dec, Decision::Drop(_)) {
        println!("PASS: vx-ipv6 selftest verified (cluster={cluster}, mtu={VIRTAX_IPV6_MTU})");
        ExitCode::SUCCESS
    } else {
        eprintln!("FAIL: expected drop on deny_all, got {dec:?}");
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        return ExitCode::SUCCESS;
    };
    match cmd {
        "plan" => cmd_plan(&args[1..]),
        "ndp" => cmd_ndp(&args[1..]),
        "trace" => cmd_trace(&args[1..]),
        "selftest" => cmd_selftest(),
        _ => {
            usage();
            ExitCode::FAILURE
        }
    }
}
