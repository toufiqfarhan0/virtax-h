// SPDX-License-Identifier: Apache-2.0
//! Real Linux kernel `BPF_PROG_TEST_RUN` suite for `at_the_srv6_fabric`.
//! Runs 13 raw Ethernet assertions straight inside the compiled `virtax-worker-ebpf`
//! TCX classifier on Linux >= 6.17 (isolated in-memory `VX_SRV6_WAYS` & `VX_SRV6_STATS` maps).
//!
//! Run on Linux with sudo/CAP_BPF:
//!   sudo cargo run --release -- /path/to/virtax-worker-ebpf

use aya::maps::{Array, PerCpuArray};
use aya::programs::tc::SchedClassifier;
use aya::programs::{TestRun, TestRunOptions};
use aya::{Ebpf, EbpfLoader, Pod};

const MOST_WAYS: usize = 8;
const TC_ACT_UNSPEC: u32 = u32::MAX; // -1 (TCX_NEXT)
const TC_ACT_OK: u32 = 0;
const TC_ACT_SHOT: u32 = 2;

const STAT_BYPASS: u32 = 8;
const STAT_ACCEPT: u32 = 9;
const STAT_DROP_BAD_SRH: u32 = 10;
const STAT_DROP_NO_WAY: u32 = 11;
const STAT_DROP_SHORT: u32 = 12;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Way6 {
    spine_sid: [u8; 16],
    egress_sid: [u8; 16],
    router: [u8; 6],
    active: u8,
    _pad: u8,
}
unsafe impl Pod for Way6 {}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ways6 {
    count: u32,
    ways: [Way6; MOST_WAYS],
}
unsafe impl Pod for Ways6 {}

impl Default for Ways6 {
    fn default() -> Self {
        Self {
            count: 0,
            ways: [Way6::default(); MOST_WAYS],
        }
    }
}

fn eth_ipv4_frame() -> Vec<u8> {
    let mut b = vec![0u8; 60];
    b[12..14].copy_from_slice(&[0x08, 0x00]);
    b[14] = 0x45;
    b
}

fn eth_ipv6_tcp_frame() -> Vec<u8> {
    let mut b = vec![0u8; 74];
    b[12..14].copy_from_slice(&[0x86, 0xdd]);
    b[14] = 0x60;
    b[20] = 6; // TCP (not Routing=43)
    b[21] = 64;
    b
}

fn eth_ipv6_srh_frame(
    flow_label: u32,
    hdr_ext_len: u8,
    routing_type: u8,
    segments_left: u8,
    last_entry: u8,
    seg_count: usize,
) -> Vec<u8> {
    let payload_len = 8 + seg_count * 16 + 40;
    let mut b = vec![0u8; 14 + 40 + 8 + seg_count * 16 + 40];
    b[12..14].copy_from_slice(&[0x86, 0xdd]);
    b[14] = 0x60;
    b[15] = ((flow_label >> 16) & 0x0f) as u8;
    b[16] = ((flow_label >> 8) & 0xff) as u8;
    b[17] = (flow_label & 0xff) as u8;
    b[18..20].copy_from_slice(&(payload_len as u16).to_be_bytes());
    b[20] = 43; // Next Header: Routing (SRH)
    b[21] = 63; // Hop Limit
    b[54] = 41; // inner IPv6
    b[55] = hdr_ext_len;
    b[56] = routing_type;
    b[57] = segments_left;
    b[58] = last_entry;
    b[59] = 0; // flags
    b
}

fn run_one(ebpf: &Ebpf, frame: &[u8], repeat: u32) -> (u32, u128) {
    let prog: &SchedClassifier = ebpf
        .program("at_the_srv6_fabric")
        .unwrap()
        .try_into()
        .unwrap();
    let mut out = vec![0u8; frame.len().max(64)];
    let opts = TestRunOptions {
        data_in: Some(frame),
        data_out: Some(&mut out),
        ctx_in: None,
        ctx_out: None,
        repeat,
        ..Default::default()
    };
    let res = prog.test_run(opts).expect("BPF_PROG_TEST_RUN failed");
    (res.return_value, res.duration.as_nanos())
}

fn read_stat(ebpf: &Ebpf, slot: u32) -> u64 {
    let stats: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.map("VX_SRV6_STATS").unwrap()).unwrap();
    let values = stats.get(&slot, 0).expect("read VX_SRV6_STATS");
    values.iter().sum()
}

fn set_ways(ebpf: &mut Ebpf, table: Ways6) {
    let mut ways: Array<_, Ways6> = Array::try_from(
        ebpf.map_mut("VX_SRV6_WAYS")
            .expect("missing VX_SRV6_WAYS map"),
    )
    .expect("VX_SRV6_WAYS type mismatch");
    ways.set(0, &table, 0).expect("seed VX_SRV6_WAYS");
}

fn main() {
    let elf_path = std::env::args()
        .nth(1)
        .expect("usage: vx-bpf-srv6-test-run /path/to/virtax-worker-ebpf");

    let mut ebpf = EbpfLoader::new()
        .load_file(&elf_path)
        .expect("failed to load virtax-worker-ebpf ELF");

    {
        let prog: &mut SchedClassifier = ebpf
            .program_mut("at_the_srv6_fabric")
            .expect("missing at_the_srv6_fabric program")
            .try_into()
            .expect("program is not SchedClassifier");
        prog.load()
            .expect("kernel BPF verifier rejected at_the_srv6_fabric");
    }

    let mut table = Ways6::default();
    table.count = 2;
    table.ways[0] = Way6 {
        spine_sid: [0xfd, 0x1f, 0xb1, 0x5d, 0x3e, 0xc4, 0x0a, 0x01, 0x01, 0, 0, 1, 0, 0, 0, 0],
        egress_sid: [0xfd, 0x1f, 0xb1, 0x5d, 0x3e, 0xc4, 0, 2, 0x12, 0, 0, 0x64, 0, 0, 0, 0],
        router: [0x02, 0, 0, 0, 0, 1],
        active: 1,
        _pad: 0,
    };
    table.ways[1] = Way6 {
        spine_sid: [0xfd, 0x1f, 0xb1, 0x5d, 0x3e, 0xc4, 0x0b, 0x01, 0x01, 0, 0, 1, 0, 0, 0, 0],
        egress_sid: [0xfd, 0x1f, 0xb1, 0x5d, 0x3e, 0xc4, 0, 2, 0x12, 0, 0, 0x64, 0, 0, 0, 0],
        router: [0x02, 0, 0, 0, 0, 2],
        active: 1,
        _pad: 0,
    };
    set_ways(&mut ebpf, table);

    let mut passed = 0usize;
    let check = |name: &str, ok: bool, detail: String, passed: &mut usize| {
        assert!(ok, "FAIL [{name}]: {detail}");
        *passed += 1;
        println!("PASS [{:02}] {:<42} {}", *passed, name, detail);
    };

    // 1. IPv4 fast bypass -> TCX_NEXT (-1)
    let (rc, ns) = run_one(&ebpf, &eth_ipv4_frame(), 1000);
    check("ipv4_bypass_tcx_next", rc == TC_ACT_UNSPEC, format!("rc={rc} {ns} ns/pkt"), &mut passed);

    // 2. Non-SRH IPv6 TCP fast bypass -> TCX_NEXT (-1)
    let (rc, ns) = run_one(&ebpf, &eth_ipv6_tcp_frame(), 1000);
    check("ipv6_non_srh_bypass_tcx_next", rc == TC_ACT_UNSPEC, format!("rc={rc} {ns} ns/pkt"), &mut passed);

    // 3. Valid 2-SID SRH Type 4 -> TC_ACT_OK (0)
    let valid_srh = eth_ipv6_srh_frame(0x12345, 4, 4, 1, 1, 2);
    let (rc, ns) = run_one(&ebpf, &valid_srh, 1000);
    check("valid_2sid_srh_accept", rc == TC_ACT_OK, format!("rc={rc} {ns} ns/pkt"), &mut passed);

    // 4. Flow-sticky ECMP: repeat same flow label 10x -> all 10 land on the exact same way
    let s0_before = read_stat(&ebpf, 0);
    let s1_before = read_stat(&ebpf, 1);
    for _ in 0..10 {
        let (rc, _) = run_one(&ebpf, &valid_srh, 1);
        assert_eq!(rc, TC_ACT_OK);
    }
    let s0_delta = read_stat(&ebpf, 0) - s0_before;
    let s1_delta = read_stat(&ebpf, 1) - s1_before;
    let sticky_ok = (s0_delta == 10 && s1_delta == 0) || (s0_delta == 0 && s1_delta == 10);
    let chosen_way = if s1_delta == 10 { 1 } else { 0 };
    check("ecmp_flow_sticky_same_label", sticky_ok, format!("way={chosen_way} (s0={s0_delta}, s1={s1_delta})"), &mut passed);

    // 5. Active-active ECMP distribution across BOTH spine-a (0) and spine-b (1)
    let w0_before = read_stat(&ebpf, 0);
    let w1_before = read_stat(&ebpf, 1);
    for label in 1u32..=64 {
        let f = eth_ipv6_srh_frame(label, 4, 4, 1, 1, 2);
        let (rc, _) = run_one(&ebpf, &f, 1);
        assert_eq!(rc, TC_ACT_OK);
    }
    let w0_delta = read_stat(&ebpf, 0) - w0_before;
    let w1_delta = read_stat(&ebpf, 1) - w1_before;
    check(
        "ecmp_64_flows_hit_both_spines",
        w0_delta >= 20 && w1_delta >= 20 && (w0_delta + w1_delta) == 64,
        format!("way0={w0_delta} way1={w1_delta}"),
        &mut passed,
    );

    // 6. Malformed routing_type = 2 (RH0) -> TC_ACT_SHOT
    let bad_type = eth_ipv6_srh_frame(7, 4, 2, 1, 1, 2);
    let (rc, ns) = run_one(&ebpf, &bad_type, 1000);
    check("drop_srh_bad_routing_type_2", rc == TC_ACT_SHOT, format!("rc={rc} {ns} ns/pkt"), &mut passed);

    // 7. Odd hdr_ext_len = 3 -> TC_ACT_SHOT
    let odd_len = eth_ipv6_srh_frame(7, 3, 4, 1, 1, 2);
    let (rc, ns) = run_one(&ebpf, &odd_len, 1000);
    check("drop_srh_odd_hdr_ext_len", rc == TC_ACT_SHOT, format!("rc={rc} {ns} ns/pkt"), &mut passed);

    // 8. seg_count > MAX_SRH_SIDS (hdr_ext_len = 10 -> 5 SIDs) -> TC_ACT_SHOT
    let too_many = eth_ipv6_srh_frame(7, 10, 4, 4, 4, 5);
    let (rc, ns) = run_one(&ebpf, &too_many, 1000);
    check("drop_srh_exceeds_max_sids", rc == TC_ACT_SHOT, format!("rc={rc} {ns} ns/pkt"), &mut passed);

    // 9. segments_left > last_entry -> TC_ACT_SHOT
    let bad_sl = eth_ipv6_srh_frame(7, 4, 4, 2, 1, 2);
    let (rc, ns) = run_one(&ebpf, &bad_sl, 1000);
    check("drop_srh_segleft_gt_last_entry", rc == TC_ACT_SHOT, format!("rc={rc} {ns} ns/pkt"), &mut passed);

    // 10. Santa-caught u8 overflow probe: last_entry = 255 -> TC_ACT_SHOT (no wrap/panic)
    let overflow = eth_ipv6_srh_frame(7, 4, 4, 1, 255, 2);
    let (rc, ns) = run_one(&ebpf, &overflow, 1000);
    check("drop_srh_last_entry_255_overflow", rc == TC_ACT_SHOT, format!("rc={rc} {ns} ns/pkt"), &mut passed);

    // 11. Truncated SRH (header claims 2 SIDs, packet stops right after 8B fixed header) -> TC_ACT_SHOT
    let trunc = eth_ipv6_srh_frame(7, 4, 4, 1, 1, 2)[..62].to_vec();
    let (rc, ns) = run_one(&ebpf, &trunc, 1000);
    check("drop_srh_truncated_payload", rc == TC_ACT_SHOT, format!("rc={rc} {ns} ns/pkt"), &mut passed);

    // 12. In-kernel failover: mark spine-a (way 0) inactive -> 20/20 flows route to way 1!
    table.ways[0].active = 0;
    set_ways(&mut ebpf, table);
    let fo_w0_before = read_stat(&ebpf, 0);
    let fo_w1_before = read_stat(&ebpf, 1);
    for label in 100u32..120 {
        let f = eth_ipv6_srh_frame(label, 4, 4, 1, 1, 2);
        let (rc, _) = run_one(&ebpf, &f, 1);
        assert_eq!(rc, TC_ACT_OK);
    }
    let fo_w0_delta = read_stat(&ebpf, 0) - fo_w0_before;
    let fo_w1_delta = read_stat(&ebpf, 1) - fo_w1_before;
    check(
        "in_kernel_failover_to_spine_b",
        fo_w0_delta == 0 && fo_w1_delta == 20,
        format!("way0_delta={fo_w0_delta} way1_delta={fo_w1_delta}"),
        &mut passed,
    );

    // 13. All ways inactive -> TC_ACT_SHOT (fail closed)
    table.ways[1].active = 0;
    set_ways(&mut ebpf, table);
    let (rc, ns) = run_one(&ebpf, &valid_srh, 1000);
    check(
        "drop_when_all_ways_inactive",
        rc == TC_ACT_SHOT && read_stat(&ebpf, STAT_DROP_NO_WAY) >= 1000,
        format!(
            "rc={rc} {ns} ns/pkt bypass={} accept={} bad_srh={} short={} no_way={}",
            read_stat(&ebpf, STAT_BYPASS),
            read_stat(&ebpf, STAT_ACCEPT),
            read_stat(&ebpf, STAT_DROP_BAD_SRH),
            read_stat(&ebpf, STAT_DROP_SHORT),
            read_stat(&ebpf, STAT_DROP_NO_WAY),
        ),
        &mut passed,
    );

    println!("\nALL {passed}/13 SRv6 BPF_PROG_TEST_RUN ASSERTIONS PASSED!");
}
