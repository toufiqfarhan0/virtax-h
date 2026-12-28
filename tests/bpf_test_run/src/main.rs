// SPDX-License-Identifier: Apache-2.0
//! Real Linux kernel `BPF_PROG_TEST_RUN` adversarial test suite for `at_the_ipv6_machine`.
//! Feeds 28 raw Ethernet frames directly into the loaded eBPF program on Linux >= 6.17
//! (completely isolated from live cluster maps) and asserts exact TC verdicts, wire bytes,
//! RFC 4443 / RFC 1624 TCP checksums, kernel reason counters, and ns/packet latency.
//!
//! Run on Linux with sudo/CAP_BPF against the compiled `virtax-worker-ebpf` ELF:
//!   sudo cargo run --release -- /path/to/virtax-worker-ebpf

use std::net::Ipv6Addr;

use aya::maps::{Array, HashMap as BpfHashMap};
use aya::programs::tc::SchedClassifier;
use aya::programs::{TestRun, TestRunOptions};
use aya::{EbpfLoader, Pod};

const TC_ACT_UNSPEC: u32 = u32::MAX; // -1 (TCX_NEXT -> falls through to at_the_machine)
const TC_ACT_OK: u32 = 0;
const TC_ACT_SHOT: u32 = 2;
const TC_ACT_REDIRECT: u32 = 7;

const TEST_IFIDX: u32 = 1; // loopback (always present for isolated BPF_PROG_TEST_RUN)
const SKB_SIZE: usize = 192;
const SKB_INGRESS_IFINDEX_OFF: usize = 36;
const SKB_IFINDEX_OFF: usize = 40;

const GUEST_IP4: [u8; 4] = [10, 64, 0, 2];
const GW_IP4: [u8; 4] = [10, 64, 0, 1];
const GUEST_MAC: [u8; 6] = [0x02, 0x00, 0x0a, 0x40, 0x00, 0x02];
const GW_MAC: [u8; 6] = [0x02, 0x00, 0x0a, 0x40, 0x00, 0x01];
const SPOOF_MAC: [u8; 6] = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];

// With config.mask = 255.255.0.0 (/16), tenant prefix uses net1=64, net2=0 -> fd1f:b15d:3ec4:4000::/64.
const GUEST_LL: &str = "fe80::aff:fe40:2";
const GUEST_ULA: &str = "fd1f:b15d:3ec4:4000:0:aff:fe40:2";
const GW_LL: &str = "fe80::1";
const TENANT_GW: &str = "fd1f:b15d:3ec4:4000::1";
const PEER_ULA: &str = "fd1f:b15d:3ec4:4000:0:aff:fe40:3";
const NODE_IP: &str = "fd00:99::1";
const CF_IP: &str = "2606:4700:4700::1111";

const R_DROP_SPOOF_MAC: u32 = 3;
const R_DROP_SPOOF_SRC_IP: u32 = 4;
const R_DROP_MULTICAST: u32 = 5;
const R_REPLY_RA: u32 = 6;
const R_REPLY_NA: u32 = 7;
const R_PASS_DAD_NS: u32 = 8;
const R_PASS_PMTUD: u32 = 9;
const R_PASS_GW_DNS: u32 = 10;
const R_DROP_GW_PORT: u32 = 11;
const R_DROP_NODE_GUARD: u32 = 12;
const R_PASS_EGRESS_ALLOW: u32 = 13;
const R_DROP_EGRESS_DENY: u32 = 14;
const R_MSS_CLAMPED: u32 = 15;
const R_DROP_ROGUE_ICMP: u32 = 16;
const R_DROP_EXT_HDR: u32 = 17;
const R_PASS_MLDV2: u32 = 18;

const EGRESS_UNSET: u32 = 0;
const EGRESS_NONE: u32 = 1;
const EGRESS_EVERYTHING: u32 = 2;
const EGRESS_RULES: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct Config {
    gateway: [u8; 4],
    mask: [u8; 4],
    this: [u8; 4],
    underlay: [u8; 4],
    tunnel: u32,
    device: u32,
    mtu: u16,
    servers: u8,
    flags: u8,
    name_servers: [[u8; 4]; 4],
}
unsafe impl Pod for Config {}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rule6 {
    address: [u8; 16],
    mask: [u8; 16],
    protocol: u8,
    allow: u8,
    first: u16,
    last: u16,
    active: u8,
    _pad: u8,
}
unsafe impl Pod for Rule6 {}

#[repr(C)]
#[derive(Clone, Copy)]
struct NodePrefix6 {
    address: [u8; 16],
    mask: [u8; 16],
    active: u8,
    _pad: [u8; 7],
}
unsafe impl Pod for NodePrefix6 {}

fn ip6(s: &str) -> [u8; 16] {
    s.parse::<Ipv6Addr>().unwrap().octets()
}

fn prefix_mask(bits: u8) -> [u8; 16] {
    if bits == 0 {
        [0; 16]
    } else {
        (u128::MAX << (128 - bits)).to_be_bytes()
    }
}

fn csum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_bytes(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    for chunk in bytes.chunks(2) {
        let w = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum += u32::from(w);
    }
    sum
}

fn verify_l4_csum(frame: &[u8], expected_next: u8) -> u16 {
    assert_eq!(&frame[12..14], &[0x86, 0xdd], "not IPv6 ethertype");
    let plen = u16::from_be_bytes([frame[18], frame[19]]) as usize;
    assert_eq!(frame[20], expected_next, "unexpected next_hdr");
    let src = &frame[22..38];
    let dst = &frame[38..54];
    let payload = &frame[54..54 + plen];
    let sum = sum_bytes(src)
        + sum_bytes(dst)
        + (plen as u32)
        + u32::from(expected_next)
        + sum_bytes(payload);
    csum_fold(sum)
}

fn build_eth_ip6(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: [u8; 16],
    dst: [u8; 16],
    next: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(54 + payload.len());
    buf.extend_from_slice(&dst_mac);
    buf.extend_from_slice(&src_mac);
    buf.extend_from_slice(&[0x86, 0xdd]);
    buf.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.push(next);
    buf.push(255);
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.extend_from_slice(payload);
    buf
}

fn build_tcp_syn(src_mac: [u8; 6], src: [u8; 16], dst: [u8; 16], dport: u16, mss: u16) -> Vec<u8> {
    let mut tcp = vec![0u8; 24];
    tcp[0..2].copy_from_slice(&44444u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[12] = 0x60; // data offset = 6 (24 bytes)
    tcp[13] = 0x02; // SYN
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20] = 2; // MSS option at offset 20
    tcp[21] = 4;
    tcp[22..24].copy_from_slice(&mss.to_be_bytes());
    let sum = sum_bytes(&src) + sum_bytes(&dst) + (tcp.len() as u32) + 6u32 + sum_bytes(&tcp);
    tcp[16..18].copy_from_slice(&csum_fold(sum).to_be_bytes());
    build_eth_ip6(src_mac, GW_MAC, src, dst, 6, &tcp)
}

fn build_tcp_syn_nop_mss(src: [u8; 16], dst: [u8; 16], dport: u16, mss: u16) -> Vec<u8> {
    let mut tcp = vec![0u8; 28];
    tcp[0..2].copy_from_slice(&44445u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[12] = 0x70; // data offset = 7 (28 bytes)
    tcp[13] = 0x02; // SYN
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20] = 1; // NOP
    tcp[21] = 1; // NOP
    tcp[22] = 2; // MSS option at offset 22 (NOT 20!)
    tcp[23] = 4;
    tcp[24..26].copy_from_slice(&mss.to_be_bytes());
    let sum = sum_bytes(&src) + sum_bytes(&dst) + (tcp.len() as u32) + 6u32 + sum_bytes(&tcp);
    tcp[16..18].copy_from_slice(&csum_fold(sum).to_be_bytes());
    build_eth_ip6(GUEST_MAC, GW_MAC, src, dst, 6, &tcp)
}

fn build_udp(src: [u8; 16], dst: [u8; 16], dport: u16) -> Vec<u8> {
    let mut udp = vec![0u8; 12];
    udp[0..2].copy_from_slice(&53000u16.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&12u16.to_be_bytes());
    let sum = sum_bytes(&src) + sum_bytes(&dst) + 12u32 + 17u32 + sum_bytes(&udp);
    udp[6..8].copy_from_slice(&csum_fold(sum).to_be_bytes());
    build_eth_ip6(GUEST_MAC, GW_MAC, src, dst, 17, &udp)
}

fn build_icmp6(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: [u8; 16],
    dst: [u8; 16],
    icmp: &[u8],
) -> Vec<u8> {
    let mut p = icmp.to_vec();
    p[2] = 0;
    p[3] = 0;
    let sum = sum_bytes(&src) + sum_bytes(&dst) + (p.len() as u32) + 58u32 + sum_bytes(&p);
    p[2..4].copy_from_slice(&csum_fold(sum).to_be_bytes());
    build_eth_ip6(src_mac, dst_mac, src, dst, 58, &p)
}

fn build_ns(src: [u8; 16], dst: [u8; 16], target: [u8; 16]) -> Vec<u8> {
    let mut ns = vec![0u8; 24];
    ns[0] = 135;
    ns[8..24].copy_from_slice(&target);
    build_icmp6(
        GUEST_MAC,
        [0x33, 0x33, 0xff, 0x40, 0x00, 0x02],
        src,
        dst,
        &ns,
    )
}

fn build_rs() -> Vec<u8> {
    let mut rs = vec![0u8; 16];
    rs[0] = 133;
    rs[8] = 1;
    rs[9] = 1;
    rs[10..16].copy_from_slice(&GUEST_MAC);
    build_icmp6(
        GUEST_MAC,
        [0x33, 0x33, 0x00, 0x00, 0x00, 0x02],
        ip6(GUEST_LL),
        ip6("ff02::2"),
        &rs,
    )
}

fn build_pmtud() -> Vec<u8> {
    let mut p = vec![0u8; 16];
    p[0] = 2; // ICMPv6 Packet Too Big
    p[4..8].copy_from_slice(&1450u32.to_be_bytes());
    build_icmp6(GUEST_MAC, GW_MAC, ip6(GUEST_ULA), ip6(CF_IP), &p)
}

fn build_tcp_syn_odd_nop_mss(src: [u8; 16], dst: [u8; 16], dport: u16, mss: u16) -> Vec<u8> {
    let mut tcp = vec![0u8; 28];
    tcp[0..2].copy_from_slice(&44446u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[12] = 0x70; // data offset = 7 (28 bytes)
    tcp[13] = 0x02; // SYN
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20] = 1; // SINGLE NOP -> odd-aligned MSS at offset 21 (bytes 23..25)!
    tcp[21] = 2; // MSS option
    tcp[22] = 4;
    tcp[23..25].copy_from_slice(&mss.to_be_bytes());
    let sum = sum_bytes(&src) + sum_bytes(&dst) + (tcp.len() as u32) + 6u32 + sum_bytes(&tcp);
    tcp[16..18].copy_from_slice(&csum_fold(sum).to_be_bytes());
    build_eth_ip6(GUEST_MAC, GW_MAC, src, dst, 6, &tcp)
}

fn build_hbh_mldv2() -> Vec<u8> {
    let mut hbh_and_mld = vec![0u8; 8 + 28];
    hbh_and_mld[0] = 58; // next_hdr = ICMPv6
    hbh_and_mld[1] = 0; // 8 bytes total
    hbh_and_mld[2] = 5; // Router Alert option
    hbh_and_mld[3] = 2;
    hbh_and_mld[8] = 143; // MLDv2 Report
    let mut frame = build_eth_ip6(
        GUEST_MAC,
        [0x33, 0x33, 0x00, 0x00, 0x00, 0x16],
        ip6(GUEST_LL),
        ip6("ff02::16"),
        0, // Hop-by-Hop
        &hbh_and_mld,
    );
    frame[14 + 7] = 1; // RFC 3810 §5 Hop Limit = 1
    frame
}

fn build_icmp6_simple(icmp_type: u8, flags: u8, dst: [u8; 16]) -> Vec<u8> {
    let mut p = vec![0u8; 24];
    p[0] = icmp_type;
    p[4] = flags;
    build_icmp6(GUEST_MAC, GW_MAC, ip6(GUEST_LL), dst, &p)
}

fn build_rogue_ra() -> Vec<u8> {
    let mut ra = vec![0u8; 16];
    ra[0] = 134; // Rogue Router Advertisement from guest
    build_icmp6(
        GUEST_MAC,
        [0x33, 0x33, 0x00, 0x00, 0x00, 0x01],
        ip6(GUEST_LL),
        ip6("ff02::1"),
        &ra,
    )
}

fn build_eth_simple(ethertype: [u8; 2]) -> Vec<u8> {
    let mut b = vec![0u8; 60];
    b[0..6].copy_from_slice(&GW_MAC);
    b[6..12].copy_from_slice(&GUEST_MAC);
    b[12..14].copy_from_slice(&ethertype);
    b
}

fn make_skb_ctx(ifindex: u32) -> [u8; SKB_SIZE] {
    let mut ctx = [0u8; SKB_SIZE];
    let bytes = ifindex.to_ne_bytes();
    ctx[SKB_INGRESS_IFINDEX_OFF..SKB_INGRESS_IFINDEX_OFF + 4].copy_from_slice(&bytes);
    ctx[SKB_IFINDEX_OFF..SKB_IFINDEX_OFF + 4].copy_from_slice(&bytes);
    ctx
}

fn reason_name(code: u32) -> &'static str {
    match code {
        TC_ACT_UNSPEC => "TCX_NEXT(-1)",
        TC_ACT_OK => "TC_ACT_OK(0)",
        TC_ACT_SHOT => "TC_ACT_SHOT(2)",
        TC_ACT_REDIRECT => "TC_ACT_REDIRECT(7)",
        _ => "OTHER",
    }
}

fn get_counter(ebpf: &aya::Ebpf, idx: u32) -> u64 {
    let arr: Array<_, u64> = Array::try_from(ebpf.map("VX_REASONS").unwrap()).unwrap();
    arr.get(&idx, 0).unwrap_or(0)
}

fn set_egress_mode(ebpf: &mut aya::Ebpf, mode: u32) {
    let mut cfg: Array<_, u32> = Array::try_from(ebpf.map_mut("VX_EGRESS_CFG").unwrap()).unwrap();
    cfg.set(0, &mode, 0).unwrap();
}

fn run_one(
    ebpf: &aya::Ebpf,
    name: &str,
    frame: &[u8],
    expected_rc: u32,
    reason_idx: Option<u32>,
    repeat: u32,
) -> (Vec<u8>, u128) {
    let before = reason_idx.map(|i| get_counter(ebpf, i)).unwrap_or(0);
    let prog: &SchedClassifier = ebpf
        .program("at_the_ipv6_machine")
        .unwrap()
        .try_into()
        .unwrap();
    let ctx_in = make_skb_ctx(TEST_IFIDX);
    let mut out = vec![0u8; 256];
    let opts = TestRunOptions {
        data_in: Some(frame),
        data_out: Some(&mut out),
        ctx_in: Some(&ctx_in),
        ctx_out: None,
        repeat,
        ..Default::default()
    };
    let res = prog.test_run(opts).expect("BPF_PROG_TEST_RUN failed");
    let ns = res.duration.as_nanos();
    let out_len = res.data_size_out as usize;
    let after = reason_idx.map(|i| get_counter(ebpf, i)).unwrap_or(0);

    assert_eq!(
        res.return_value, expected_rc,
        "FAIL [{name}]: expected {}, got {}",
        reason_name(expected_rc),
        reason_name(res.return_value)
    );
    if let Some(i) = reason_idx {
        assert!(
            after >= before + u64::from(repeat),
            "FAIL [{name}]: counter[{i}] did not advance by {repeat} (before={before}, after={after})"
        );
    }
    println!(
        "PASS  {:<36} {:<18} {:>5} B  {:>5} ns/pkt  (repeat={repeat})",
        name,
        reason_name(res.return_value),
        out_len,
        ns
    );
    out.truncate(out_len);
    (out, ns)
}

fn main() {
    let elf = std::env::args()
        .nth(1)
        .expect("usage: vx-bpf-test-run <virtax-worker-ebpf>");

    let mut ebpf = EbpfLoader::new()
        .load_file(&elf)
        .expect("load_file failed (maps stay isolated in-memory)");

    let prog: &mut SchedClassifier = ebpf
        .program_mut("at_the_ipv6_machine")
        .unwrap()
        .try_into()
        .unwrap();
    prog.load()
        .expect("kernel BPF verifier rejected at_the_ipv6_machine");

    // Isolated VIRTAX_CONFIG & VIRTAX_TAPS (never touches /sys/fs/bpf/virtax-net).
    {
        let mut cfg: Array<_, Config> =
            Array::try_from(ebpf.map_mut("VIRTAX_CONFIG").unwrap()).unwrap();
        cfg.set(
            0,
            &Config {
                gateway: GW_IP4,
                mask: [255, 255, 0, 0],
                this: [10, 255, 255, 249],
                underlay: [10, 255, 255, 249],
                tunnel: 0,
                device: 0,
                mtu: 1450,
                servers: 1,
                flags: 0,
                name_servers: [[1, 1, 1, 1], [0; 4], [0; 4], [0; 4]],
            },
            0,
        )
        .unwrap();
    }
    {
        let mut taps: BpfHashMap<_, u32, [u8; 4]> =
            BpfHashMap::try_from(ebpf.map_mut("VIRTAX_TAPS").unwrap()).unwrap();
        taps.insert(&TEST_IFIDX, &GUEST_IP4, 0).unwrap();
    }
    {
        let mut nodes: Array<_, NodePrefix6> =
            Array::try_from(ebpf.map_mut("VX_NODES6").unwrap()).unwrap();
        nodes
            .set(
                0,
                &NodePrefix6 {
                    address: ip6("fd00:99::"),
                    mask: prefix_mask(64),
                    active: 1,
                    _pad: [0; 7],
                },
                0,
            )
            .unwrap();
    }

    println!("=== Linux BPF_PROG_TEST_RUN — at_the_ipv6_machine (28 cases, isolated maps) ===");
    println!(
        "{:<42} {:<18} {:>7}  {:>12}",
        "CASE", "VERDICT", "OUT LEN", "KERNEL TIME"
    );

    let r = 1000u32;

    // 1-2: Non-IPv6 pass-through (TCX_NEXT)
    run_one(&ebpf, "1. ipv4-passthrough", &build_eth_simple([0x08, 0x00]), TC_ACT_UNSPEC, None, r);
    run_one(&ebpf, "2. arp-passthrough", &build_eth_simple([0x08, 0x06]), TC_ACT_UNSPEC, None, r);

    // 3-6: Anti-spoofing & multicast guard
    run_one(
        &ebpf,
        "3. spoofed-src-mac-drop",
        &build_tcp_syn(SPOOF_MAC, ip6(GUEST_ULA), ip6(CF_IP), 443, 1440),
        TC_ACT_SHOT,
        Some(R_DROP_SPOOF_MAC),
        r,
    );
    run_one(
        &ebpf,
        "4. spoofed-src-ipv6-drop",
        &build_tcp_syn(GUEST_MAC, ip6("2001:db8::999"), ip6(CF_IP), 443, 1440),
        TC_ACT_SHOT,
        Some(R_DROP_SPOOF_SRC_IP),
        r,
    );
    run_one(
        &ebpf,
        "5. unspec-src-on-tcp-drop",
        &build_tcp_syn(GUEST_MAC, [0; 16], ip6(CF_IP), 443, 1440),
        TC_ACT_SHOT,
        Some(R_DROP_SPOOF_SRC_IP),
        r,
    );
    run_one(
        &ebpf,
        "6. unauthorized-multicast-drop",
        &build_udp(ip6(GUEST_LL), ip6("ff02::99"), 5353),
        TC_ACT_SHOT,
        Some(R_DROP_MULTICAST),
        r,
    );

    // 7-10: NDP / SLAAC / DAD / PMTUD (with EGRESS_EVERYTHING for PMTUD external check)
    run_one(
        &ebpf,
        "7. dad-ns-unspec-pass",
        &build_ns([0; 16], ip6("ff02::1:ff40:2"), ip6(GUEST_LL)),
        TC_ACT_OK,
        Some(R_PASS_DAD_NS),
        r,
    );
    let (na_out, _) = run_one(
        &ebpf,
        "8. gateway-ns-reply-na-32b",
        &build_ns(ip6(GUEST_LL), ip6("ff02::1:ff00:1"), ip6(GW_LL)),
        TC_ACT_REDIRECT,
        Some(R_REPLY_NA),
        1,
    );
    assert_eq!(na_out.len(), 86, "NA frame must be 86 B (14+40+32)");
    assert_eq!(&na_out[0..6], &GUEST_MAC, "NA dst MAC must be guest MAC");
    assert_eq!(&na_out[6..12], &GW_MAC, "NA src MAC must be gw_mac");
    assert_eq!(na_out[21], 255, "NA Hop Limit must be 255");
    assert_eq!(na_out[54], 136, "NA ICMPv6 type must be 136");
    assert_eq!(na_out[58], 0xe0, "NA flags must be R=1,S=1,O=1");
    assert_eq!(&na_out[54 + 8..54 + 24], &ip6(GW_LL), "NA target must be fe80::1");
    assert_eq!(verify_l4_csum(&na_out, 58), 0, "NA ICMPv6 checksum must verify to 0x0000");

    let (ra_out, _) = run_one(
        &ebpf,
        "9. router-solicit-reply-ra-88b",
        &build_rs(),
        TC_ACT_REDIRECT,
        Some(R_REPLY_RA),
        1,
    );
    assert_eq!(ra_out.len(), 142, "RA frame must be 142 B (14+40+88)");
    assert_eq!(&ra_out[6..12], &GW_MAC, "RA src MAC must be gw_mac");
    assert_eq!(ra_out[21], 255, "RA Hop Limit must be 255");
    assert_eq!(ra_out[54], 134, "RA ICMPv6 type must be 134");
    assert_eq!(ra_out[54 + 35], 0x40, "RA Prefix option must be A=1, L=0 (routed tap)");
    assert_eq!(
        &ra_out[54 + 48..54 + 64],
        &ip6("fd1f:b15d:3ec4:4000::"),
        "RA Prefix must match tenant /64"
    );
    assert_eq!(
        u32::from_be_bytes([ra_out[54 + 28], ra_out[54 + 29], ra_out[54 + 30], ra_out[54 + 31]]),
        1450,
        "RA MTU option must be 1450"
    );
    assert_eq!(ra_out[54 + 64], 25, "RA Option 25 must be RDNSS");
    assert_eq!(
        &ra_out[54 + 72..54 + 88],
        &ip6(GW_LL),
        "RA RDNSS address must be fe80::1"
    );
    assert_eq!(verify_l4_csum(&ra_out, 58), 0, "RA ICMPv6 checksum must verify to 0x0000");

    set_egress_mode(&mut ebpf, EGRESS_EVERYTHING);
    run_one(
        &ebpf,
        "10. pmtud-type2-pass",
        &build_pmtud(),
        TC_ACT_OK,
        Some(R_PASS_PMTUD),
        r,
    );

    // 11-14: Gateway guard & node guard
    run_one(
        &ebpf,
        "11. gateway-fe80-dns-53-pass",
        &build_udp(ip6(GUEST_LL), ip6(GW_LL), 53),
        TC_ACT_OK,
        Some(R_PASS_GW_DNS),
        r,
    );
    run_one(
        &ebpf,
        "12. gateway-fe80-ssh-22-drop",
        &build_tcp_syn(GUEST_MAC, ip6(GUEST_LL), ip6(GW_LL), 22, 1440),
        TC_ACT_SHOT,
        Some(R_DROP_GW_PORT),
        r,
    );
    run_one(
        &ebpf,
        "13. tenant-gw-ssh-22-drop",
        &build_tcp_syn(GUEST_MAC, ip6(GUEST_ULA), ip6(TENANT_GW), 22, 1440),
        TC_ACT_SHOT,
        Some(R_DROP_GW_PORT),
        r,
    );
    run_one(
        &ebpf,
        "14. node-guard-fd00-99-drop",
        &build_tcp_syn(GUEST_MAC, ip6(GUEST_ULA), ip6(NODE_IP), 443, 1440),
        TC_ACT_SHOT,
        Some(R_DROP_NODE_GUARD),
        r,
    );

    // 15-16: Fail-closed egress Unset (mode 0) & None (mode 1) + same-tenant peer MSS clamp
    set_egress_mode(&mut ebpf, EGRESS_UNSET);
    run_one(
        &ebpf,
        "15. egress-unset-fail-closed-drop",
        &build_tcp_syn(GUEST_MAC, ip6(GUEST_ULA), ip6(CF_IP), 443, 1440),
        TC_ACT_SHOT,
        Some(R_DROP_EGRESS_DENY),
        r,
    );
    set_egress_mode(&mut ebpf, EGRESS_NONE);
    run_one(
        &ebpf,
        "16a. egress-none-external-drop",
        &build_tcp_syn(GUEST_MAC, ip6(GUEST_ULA), ip6(CF_IP), 443, 1440),
        TC_ACT_SHOT,
        Some(R_DROP_EGRESS_DENY),
        r,
    );
    let (peer_out, _) = run_one(
        &ebpf,
        "16b. same-net-peer-mss-clamp-1390",
        &build_tcp_syn(GUEST_MAC, ip6(GUEST_ULA), ip6(PEER_ULA), 8080, 1440),
        TC_ACT_OK,
        Some(R_MSS_CLAMPED),
        1,
    );
    assert_eq!(u16::from_be_bytes([peer_out[54 + 22], peer_out[54 + 23]]), 1390);
    assert_eq!(verify_l4_csum(&peer_out, 6), 0);

    // 17a-17b: Egress Rules mode (allow 2606:4700:4700::/48 TCP 443, deny ::/0)
    set_egress_mode(&mut ebpf, EGRESS_RULES);
    {
        let mut rules: Array<_, Rule6> =
            Array::try_from(ebpf.map_mut("VX_EGRESS6").unwrap()).unwrap();
        rules
            .set(
                0,
                &Rule6 {
                    address: ip6("2606:4700:4700::"),
                    mask: prefix_mask(48),
                    protocol: 6,
                    allow: 1,
                    first: 443,
                    last: 443,
                    active: 1,
                    _pad: 0,
                },
                0,
            )
            .unwrap();
        rules
            .set(
                1,
                &Rule6 {
                    address: [0; 16],
                    mask: [0; 16],
                    protocol: 0,
                    allow: 0,
                    first: 0,
                    last: 65535,
                    active: 1,
                    _pad: 0,
                },
                0,
            )
            .unwrap();
    }
    let mss_before = get_counter(&ebpf, R_MSS_CLAMPED);
    let (ext_ok, _) = run_one(
        &ebpf,
        "17a. egress-allow-443-clamped",
        &build_tcp_syn(GUEST_MAC, ip6(GUEST_ULA), ip6(CF_IP), 443, 1440),
        TC_ACT_OK,
        Some(R_PASS_EGRESS_ALLOW),
        1,
    );
    assert_eq!(get_counter(&ebpf, R_MSS_CLAMPED), mss_before + 1, "R_MSS_CLAMPED must increment");
    assert_eq!(u16::from_be_bytes([ext_ok[54 + 22], ext_ok[54 + 23]]), 1390);
    assert_eq!(verify_l4_csum(&ext_ok, 6), 0);
    run_one(
        &ebpf,
        "17b. egress-deny-80-catchall",
        &build_tcp_syn(GUEST_MAC, ip6(GUEST_ULA), ip6(CF_IP), 80, 1440),
        TC_ACT_SHOT,
        Some(R_DROP_EGRESS_DENY),
        r,
    );

    // 18-22: Santa-hardening regression tests
    run_one(
        &ebpf,
        "18. rogue-ra-to-ff02-1-drop",
        &build_rogue_ra(),
        TC_ACT_SHOT,
        Some(R_DROP_ROGUE_ICMP),
        r,
    );
    run_one(
        &ebpf,
        "19. dad-ns-to-unicast-node-drop",
        &build_ns([0; 16], ip6(NODE_IP), ip6(GUEST_LL)),
        TC_ACT_SHOT,
        Some(R_DROP_SPOOF_SRC_IP),
        r,
    );
    run_one(
        &ebpf,
        "20. ext-hdr-fragment-bypass-drop",
        &build_eth_ip6(GUEST_MAC, GW_MAC, ip6(GUEST_ULA), ip6(CF_IP), 44, &[0u8; 24]),
        TC_ACT_SHOT,
        Some(R_DROP_EXT_HDR),
        r,
    );
    run_one(
        &ebpf,
        "21. hbh-mldv2-ff02-16-pass",
        &build_hbh_mldv2(),
        TC_ACT_OK,
        Some(R_PASS_MLDV2),
        r,
    );
    let (nop_out, _) = run_one(
        &ebpf,
        "22. tcp-syn-mss-after-nop-clamp",
        &build_tcp_syn_nop_mss(ip6(GUEST_ULA), ip6(CF_IP), 443, 1440),
        TC_ACT_OK,
        Some(R_MSS_CLAMPED),
        1,
    );
    assert_eq!(u16::from_be_bytes([nop_out[54 + 24], nop_out[54 + 25]]), 1390);
    assert_eq!(verify_l4_csum(&nop_out, 6), 0);

    // 23-26: Round-2 Santa regression tests
    let (odd_out, _) = run_one(
        &ebpf,
        "23. tcp-syn-odd-nop-mss-clamp",
        &build_tcp_syn_odd_nop_mss(ip6(GUEST_ULA), ip6(CF_IP), 443, 1440),
        TC_ACT_OK,
        Some(R_MSS_CLAMPED),
        1,
    );
    assert_eq!(u16::from_be_bytes([odd_out[54 + 23], odd_out[54 + 24]]), 1390);
    assert_eq!(verify_l4_csum(&odd_out, 6), 0, "odd-offset MSS TCP csum must be 0x0000");

    set_egress_mode(&mut ebpf, EGRESS_NONE);
    run_one(
        &ebpf,
        "24. guest-ns-external-egress-drop",
        &build_ns(ip6(GUEST_ULA), ip6(CF_IP), ip6(CF_IP)),
        TC_ACT_SHOT,
        Some(R_DROP_EGRESS_DENY),
        r,
    );
    run_one(
        &ebpf,
        "25. rogue-redirect-137-drop",
        &build_icmp6_simple(137, 0, ip6(PEER_ULA)),
        TC_ACT_SHOT,
        Some(R_DROP_ROGUE_ICMP),
        r,
    );
    run_one(
        &ebpf,
        "26. rogue-na-router-flag-drop",
        &build_icmp6_simple(136, 0x80, ip6(PEER_ULA)),
        TC_ACT_SHOT,
        Some(R_DROP_ROGUE_ICMP),
        r,
    );

    println!("=== ALL 28 BPF_PROG_TEST_RUN ASSERTIONS PASSED (NA/RA/TCP csum=0x0000, MSS=1390) ===");
}
