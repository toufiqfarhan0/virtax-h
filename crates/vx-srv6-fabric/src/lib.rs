// SPDX-License-Identifier: Apache-2.0
//! `vx-srv6-fabric`: SRv6 multi-path fabric primitives aligned with Virtax's `fabric/` EVPN speaker.

pub mod ecmp;
pub mod evpn_bgp;
pub mod sid;
pub mod srh;

#[cfg(test)]
mod tests {
    use super::ecmp::{MOST_WAYS, Way6, Ways6, choose_way_index, select_active_way};
    use super::evpn_bgp::{
        BGP_ATTR_FLAGS_OPT_TRANS, BGP_ATTR_PREFIX_SID, Srv6ServiceAnnouncement,
        decode_prefix_sid_attr, encode_prefix_sid_attr,
    };
    use super::sid::{EndpointBehavior, SidStructure, allocate_sid, decode_sid, format_sid};
    use super::srh::{IPV6_NEXT_IPV6, SRH_ROUTING_TYPE, decode_srh, encode_srh, mtu_budget};

    const CLUSTER: [u8; 6] = [0xfd, 0x1f, 0xb1, 0x5d, 0x3e, 0xc4];

    #[test]
    fn sid_roundtrip_dt46_dt6_dt4() {
        for behavior in [
            EndpointBehavior::EndDt6,
            EndpointBehavior::EndDt4,
            EndpointBehavior::EndDt46,
        ] {
            let sid = allocate_sid(CLUSTER, 42, behavior, 10_001).expect("valid sid");
            let (worker, decoded_b, vni) = decode_sid(CLUSTER, sid).expect("decode sid");
            assert_eq!(worker, 42);
            assert_eq!(decoded_b, behavior);
            assert_eq!(vni, 10_001);
            assert!(format_sid(sid).starts_with("fd1f:b15d:3ec4:"));
        }
        assert!(allocate_sid(CLUSTER, 1, EndpointBehavior::EndDt46, 0x0100_0000).is_none());
        assert_eq!(EndpointBehavior::EndDt6.code(), 18);
        assert_eq!(EndpointBehavior::EndDt4.code(), 19);
        assert_eq!(EndpointBehavior::EndDt46.code(), 20);
    }

    #[test]
    fn srh_encode_decode_wire_order_and_mtu_budget() {
        let spine_a = allocate_sid(CLUSTER, 0x0a01, EndpointBehavior::EndX, 1).unwrap();
        let egress = allocate_sid(CLUSTER, 2, EndpointBehavior::EndDt46, 100).unwrap();
        let raw = encode_srh(IPV6_NEXT_IPV6, &[spine_a, egress], 0).expect("encode srh");
        assert_eq!(raw.len(), 40); // 8 + 2*16
        assert_eq!(raw[2], SRH_ROUTING_TYPE);
        assert_eq!(raw[3], 1); // segments_left = 1
        assert_eq!(raw[4], 1); // last_entry = 1

        let parsed = decode_srh(&raw).expect("decode srh");
        assert_eq!(parsed.next_header, IPV6_NEXT_IPV6);
        assert_eq!(parsed.segments[0], egress); // wire order reversed
        assert_eq!(parsed.segments[1], spine_a);

        // Two-SID SRH over 1500B underlay = 40 + 8 + 32 = 80B overhead -> 1420B MTU / 1360B MSS!
        let b1 = mtu_budget(1500, 1).unwrap();
        assert_eq!((b1.inner_mtu, b1.inner_ipv6_tcp_mss), (1436, 1376));
        let b2 = mtu_budget(1500, 2).unwrap();
        assert_eq!((b2.inner_mtu, b2.inner_ipv6_tcp_mss), (1420, 1360));
    }

    #[test]
    fn rfc9252_bgp_prefix_sid_roundtrip_and_reject_bad_struct() {
        let sid = allocate_sid(CLUSTER, 7, EndpointBehavior::EndDt46, 500).unwrap();
        let ann = Srv6ServiceAnnouncement {
            sid,
            behavior: EndpointBehavior::EndDt46,
            flags: 0,
            structure: Some(SidStructure::VIRTAX_DEFAULT),
        };
        let wire = encode_prefix_sid_attr(&ann).expect("encode attr 40");
        assert_eq!(wire[0], BGP_ATTR_FLAGS_OPT_TRANS);
        assert_eq!(wire[1], BGP_ATTR_PREFIX_SID);
        let decoded = decode_prefix_sid_attr(&wire).expect("decode attr 40");
        assert_eq!(decoded, ann);

        let mut bad = ann;
        bad.structure = Some(SidStructure {
            locator_block_len: 48,
            locator_node_len: 16,
            function_len: 16,
            argument_len: 16, // sums to 96 != 128
            transposition_len: 0,
            transposition_offset: 0,
        });
        assert!(encode_prefix_sid_attr(&bad).is_none());
    }

    #[test]
    fn ecmp_flow_sticky_distribution_and_failover() {
        let mut ways = [Way6::default(); MOST_WAYS];
        ways[0] = Way6 {
            spine_sid: [0xa; 16],
            egress_sid: [0xe; 16],
            router: [2, 0, 0, 0, 0, 1],
            active: 1,
            _pad: 0,
        };
        ways[1] = Way6 {
            spine_sid: [0xb; 16],
            egress_sid: [0xe; 16],
            router: [2, 0, 0, 0, 0, 2],
            active: 1,
            _pad: 0,
        };
        let mut table = Ways6 { count: 2, ways };

        let mut hit_a = 0;
        let mut hit_b = 0;
        for h in (0u32..1000).map(|i| i.wrapping_mul(2_654_435_761)) {
            match choose_way_index(h, 2).unwrap() {
                0 => hit_a += 1,
                1 => hit_b += 1,
                _ => panic!("index out of range"),
            }
        }
        assert!(hit_a > 400 && hit_b > 400, "skewed ecmp: a={hit_a}, b={hit_b}");

        // Simulate spine-a failure -> all flows fail over cleanly to spine-b.
        table.ways[0].active = 0;
        for h in [0u32, 12345, u32::MAX] {
            let chosen = select_active_way(h, &table).expect("failover way");
            assert_eq!(chosen.spine_sid, [0xb; 16]);
        }
    }
}
