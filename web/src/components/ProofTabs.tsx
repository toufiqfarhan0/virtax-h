"use client";

import { useState } from "react";
import { Check, Copy } from "@phosphor-icons/react";

type TabKey = "microvm" | "bpf" | "srv6" | "diff";

const RECEIPTS: Record<
  TabKey,
  {
    label: string;
    file: string;
    heading: string;
    note: string;
    code: string;
  }
> = {
  microvm: {
    label: "Live MicroVM",
    file: "docs/LIVE_PROOF.md",
    heading: "Stock Virtax 0.1.23 leaves guest IPv6 stuck in tentative.",
    note: "Captured verbatim on a 4 vCPU / 16 GiB boxd VM (0.1.23, kernel 6.18.0-boxd6, ABI 2, build 517bf4dd52412aa4). Upstream v0.1.25 (b04059eb6) still asserts fn ipv6_is_dropped() at worker/network/tests/programs.rs:811.",
    code: `NAME      KIND     ARCHITECTURE  ADDRESS         MEMBERSHIP  PLACEMENT  HEALTH  BUILD             RULES
ctl-0     control  x86-64        10.255.255.251                                 517bf4dd52412aa4  5-12
worker-0  worker   x86-64        10.255.255.249  serving     included   alive   517bf4dd52412aa4  5-12

$ vx machine exec mch_2c79fc0c70916c4d0308 -- ip addr
6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc pfifo_fast qlen 1000
    link/ether 02:00:0a:40:00:02 brd ff:ff:ff:ff:ff:ff
    inet 10.64.0.2/32 scope global eth0
       valid_lft forever preferred_lft forever
    inet6 fe80::aff:fe40:2/64 scope link tentative 
       valid_lft forever preferred_lft forever`,
  },
  bpf: {
    label: "Live eBPF Proof",
    file: "docs/LIVE_EBPF_PROOF.md",
    heading: "7 µs inline RS → 88B RA, SLAAC, ping6 0% loss, HTTP/IPv6 200 OK.",
    note: "Compiled cleanly against both 91f574d (1.31s) and v0.1.25 b04059eb6 (12.81s), accepted by Linux 6.18.0-boxd6 BPF verifier, and attached live at TCX ingress Order::First on real Virtax 0.1.23 microVM mch_81ef5be79eeacf3f0dab (virtax-xe604e43).",
    code: `PASS: kernel BPF verifier ACCEPTED at_the_machine on Linux 6.18.0-boxd6!
PASS: kernel BPF verifier ACCEPTED at_the_ipv6_machine on Linux 6.18.0-boxd6!

# Live capture on mch_81ef5be79eeacf3f0dab (virtax-xe604e43, ifindex=17):
18:51:30.493349 fe80::aff:fe40:2 > ff02::2: ICMP6, router solicitation, length 16
18:51:30.493356 fe80::1 > fe80::aff:fe40:2: ICMP6, router advertisement, length 88  # 7 us!

6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qlen 1000
    inet6 fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 scope global dynamic flags 100
    inet6 fe80::aff:fe40:2/64 scope link
default via fe80::1 dev eth0  metric 1024

--- fd1f:b15d:3ec4:4000::1 ping statistics ---
3 packets transmitted, 3 packets received, 0% packet loss (avg 0.224 ms)
HTTP/1.0 200 OK -> vx-ipv6-live-ok
DBG [total, noconf, notap, matched_tap, redir(7), drop(2), ok(0), next(-1)] = [19, 0, 0, 19, 1, 0, 18, 0]

# Hardened v0.1.25 BPF_PROG_TEST_RUN (28/28):
IPv4/ARP TCX_NEXT: 78-79 ns/pkt | drops: 97-322 ns/pkt | MSS 1440->1390: 670-790 ns/pkt
NS -> 32B NA: 2,090 ns/pkt | RS -> 88B RA: 2,180 ns/pkt | all NA/RA/TCP csum: 0x0000`,
  },
  srv6: {
    label: "SRv6 + EVPN BGP",
    file: "docs/SRV6_FABRIC_PROOF.md",
    heading: "Active-active 2-spine ECMP, 202/202 virtax-fabric tests, 13/13 SRv6 BPF.",
    note: "Built directly on laurci's feedback: native dual-stack SRv6 ECMP (End.DT6 + End.DX4, spine tag 0x01) on 6.18.0-boxd6, RFC 9252 Attribute 40 patched into real boxd-sh/virtax v0.1.25 fabric/, and called at_the_srv6_fabric eBPF classifier verified in-kernel.",
    code: `# 1. Live active-active 2-spine ECMP + dual-stack (tests/live/verify_srv6_multipath.sh):
V6_ECMP_MODE=native_nexthop_via_multipath   (End.DT6 table 254, ECMP_V6_FLOWS_OK=40/40 x 133,210 B)
  spine-a: 273 pkts (46,340 B) | spine-b: 250 pkts (42,426 B)
V4_ECMP_MODE=native_lwt_multipath           (End.DX4 nh4,       ECMP_V4_FLOWS_OK=40/40 x 133,210 B)
  spine-a: 247 pkts            | spine-b: 273 pkts
Failover (spine-a down): ping6 0% loss (0.083-0.104 ms), ping4 0% loss (0.088-0.108 ms)
  spine-a delta=0 | spine-b delta=+30 pkts | v4+v6 133,210 B SHA-256 EXACT MATCH
Wire: RT6 (len=4, type=4, segleft=1 -> 0, [1]fd1f:b15d:3ec4:a01:100:1::) options [mss 1360]

# 2. Real boxd-sh/virtax v0.1.25 fabric/ EVPN BGP patch (patches/virtax-fabric-srv6.patch):
cargo test -p virtax-fabric --lib -> ok. 202 passed; 0 failed; 2 ignored (25.41s)
  incl. TCP loopback, unknown Sub-Sub-TLV skip, Label-Index pass, malformed withdraw

# 3. Called eBPF classifier at_the_srv6_fabric (13/13 BPF_PROG_TEST_RUN):
PASS [01] ipv4_bypass_tcx_next         41 ns/pkt
PASS [03] valid_2sid_srh_accept        77 ns/pkt
PASS [05] ecmp_64_flows_hit_both       way0=31 way1=33
PASS [10] drop_srh_last_entry_255      72 ns/pkt
PASS [12] in_kernel_failover_spine_b   20/20 flows -> way=1
ALL 13/13 SRv6 BPF_PROG_TEST_RUN ASSERTIONS PASSED!`,
  },
  diff: {
    label: "Upstream Diff",
    file: "patches/virtax-worker-ebpf-ipv6.patch",
    heading: "Surgical diff following Virtax's own TC classifier split.",
    note: "Copy patches/worker/ebpf/src/ndp_aya.rs to worker/ebpf/src/ndp.rs before applying. worker/ebpf/src/main.rs is identical between 91f574d and v0.1.25; patches/virtax-worker-network-ipv6.patch is rebased to v0.1.25 line 1082.",
    code: `diff --git a/worker/ebpf/src/main.rs b/worker/ebpf/src/main.rs
index 4656d2f..f69d2df 100644
--- a/worker/ebpf/src/main.rs
+++ b/worker/ebpf/src/main.rs
@@ -24,6 +24,7 @@ mod hairpin;
 mod machine;
 mod maps;
 mod names;
+mod ndp;
 mod nodes;
 mod packet;
 mod wrap;
@@ -90,6 +91,26 @@ pub fn from_this_host(ctx: TcContext) -> i32 {
     }
 }
 
+/// Companion TCX ingress classifier for dual-stack IPv6 NDP/SLAAC/PMTUD on a Virtax tap.
+/// Designed to attach at \`Order::First\` ahead of \`at_the_machine\`; non-IPv6 frames
+/// return \`TC_ACT_UNSPEC\` (\`TCX_NEXT\`) and fall straight through to IPv4/ARP.
+#[classifier]
+pub fn at_the_ipv6_machine(mut ctx: TcContext) -> i32 {
+    let Some(config) = maps::config() else {
+        return aya_ebpf::bindings::TC_ACT_UNSPEC;
+    };
+    let ifindex = packet::fields(&ctx).ifindex;
+    let own = if let Some(tap) = maps::tap(ifindex) {
+        tap.address
+    } else if let Some(tap) = maps::scoped_tap(ifindex) {
+        tap.address
+    } else {
+        return aya_ebpf::bindings::TC_ACT_UNSPEC;
+    };
+    ndp::handle_ipv6_action(&mut ctx, config, own)
+}`,
  },
};

export function ProofTabs() {
  const [tab, setTab] = useState<TabKey>("microvm");
  const [copied, setCopied] = useState(false);
  const current = RECEIPTS[tab];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(current.code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div className="mt-10">
      <div
        role="tablist"
        aria-label="Live verification receipts"
        className="inline-flex flex-wrap gap-1.5 border-b border-[#DDD9CF] pb-3"
      >
        {(Object.keys(RECEIPTS) as TabKey[]).map((key) => {
          const active = key === tab;
          return (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => {
                setTab(key);
                setCopied(false);
              }}
              className={`rounded-lg px-4 py-2 text-[13.5px] font-medium transition-[background-color,color,transform] duration-150 ease-out active:scale-[0.96] ${
                active
                  ? "bg-[#2C3037] text-[#F8F7F4]"
                  : "text-[#5D626D] hover:bg-[#ECEAE3] hover:text-[#1E2024]"
              }`}
            >
              {RECEIPTS[key].label}
            </button>
          );
        })}
      </div>

      <div
        key={tab}
        className="panel-enter mt-6 overflow-hidden rounded-2xl border border-[#C9C4B8] bg-[#F1EFEA]"
      >
        <div className="flex flex-col justify-between gap-4 border-b border-[#DDD9CF] bg-[#ECEAE3] px-6 py-5 sm:flex-row sm:items-start">
          <div className="max-w-[68ch]">
            <div className="font-mono text-[11px] uppercase tracking-[0.1em] text-[#5D626D]">
              {current.file}
            </div>
            <h3 className="font-display mt-1.5 text-[20px] font-semibold tracking-[-0.02em] text-[#1E2024]">
              {current.heading}
            </h3>
            <p className="mt-2 text-[14px] leading-[1.6] text-[#5D626D]">
              {current.note}
            </p>
          </div>
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-3 py-1.5 font-mono text-[11.5px] text-[#1E2024] transition-[background-color,transform] duration-150 hover:bg-[#E3E0D7] active:scale-[0.96]"
          >
            {copied ? <Check size={13} className="text-[#1F4E37]" /> : <Copy size={13} />}
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <pre className="overflow-x-auto bg-[#F8F7F4] p-6 font-mono text-[12px] leading-[1.82] text-[#1E2024]">
          <code>{current.code}</code>
        </pre>
      </div>
    </div>
  );
}
