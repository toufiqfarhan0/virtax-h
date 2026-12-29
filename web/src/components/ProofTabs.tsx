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
    label: "Live Worker + ctl-0 v0.1.26",
    file: "docs/PROD_WORKER_PROOF.md",
    heading: "Real swapped v0.1.26 ctl-0 + worker-0 boot native dual-stack SLAAC.",
    note: "Zero custom aya loader, zero manual arp on. Both ctl-0 (36 MB) and worker-0 (67 MB) run build 8879778c328afbbf (RULES 5-14); ingress-0 stays on 0.1.23 so Virtax safely holds cluster rules at 12.",
    code: `NAME      KIND     ARCHITECTURE  ADDRESS         MEMBERSHIP  PLACEMENT  HEALTH  BUILD             RULES
ctl-0     control  x86-64        10.255.255.251                                 8879778c328afbbf  5-14
worker-0  worker   x86-64        10.255.255.249  serving     included   alive   8879778c328afbbf  5-14

$ vx machine create <disk> --net eth0=<net> --wait   # zero custom loader
6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc pfifo_fast qlen 1000
    link/ether 02:00:0a:40:00:02 brd ff:ff:ff:ff:ff:ff
    inet 10.64.0.2/32 scope global eth0
    inet6 fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 scope global dynamic flags 100
    inet6 fe80::aff:fe40:2/64 scope link
default via fe80::1 dev eth0  metric 1024

$ sudo python3 scripts/vx-ipv6-ctl.py status   # direct bpf(2), incl. clear-node
VX_REASONS: TOTAL_IPV6=73 REPLY_RA=8 PASS_DAD_NS=16 PASS_MLDV2=49
PIN_COUNT=2 (post-churn) -> PROD_WORKER_E2E_ALL_CHECKS_PASSED (E2E_RC=0)`,
  },
  bpf: {
    label: "41/41 BPF + UDP/6082",
    file: "docs/PROD_WORKER_PROOF.md",
    heading: "41/41 v0.1.26 kernel BPF_PROG_TEST_RUN + real UDP/6082 Geneve.",
    note: "Executed on the compiled v0.1.26 ELF (Linux 6.18.0-boxd6) plus real cross-VM Geneve directly on Virtax's UDP/6082 between two fra VMs with verbatim inner IPv6 TCP MSS capture.",
    code: `# at_the_ipv6_machine (28/28 on v0.1.26 ELF):
PASS  1. ipv4-passthrough               TCX_NEXT(-1)       72 ns/pkt
PASS  3. spoofed-src-mac-drop           TC_ACT_SHOT(2)     87 ns/pkt
PASS  8. gateway-ns-reply-na-32b        TC_ACT_REDIRECT  1990 ns/pkt
PASS  9. router-solicit-reply-ra-88b    TC_ACT_REDIRECT  1760 ns/pkt
PASS 24. guest-ns-external-egress-drop  TC_ACT_SHOT(2)    284 ns/pkt

# Real Cross-VM Geneve UDP/6082 (10.50.219.155 <-> 10.49.24.240, MTU 1450):
ping6: 4/4, 0% packet loss (avg 9.181 ms) | 1402B ok / 1403B message too long
curl -6 133,210 B SHA-256: ecad258e47ff61436dca7fe114458e1b78142c17f39e1e2633e7d09b20f376a0
IP6 fd1f:b15d:3ec4:6082::1.34334 > fd1f:b15d:3ec4:6082::2.18080: Flags [S], options [mss 1390,...]`,
  },
  srv6: {
    label: "SRv6 + FRR 8.4.4 BGP",
    file: "docs/PROD_WORKER_PROOF.md & docs/SRV6_FABRIC_PROOF.md",
    heading: "208 virtax-fabric + Reach.prefix_sid, FRR 8.4.4 EVPN peer, PerCpuArray BPF.",
    note: "Built directly on laurci's feedback: real v0.1.26 fabric/ patch forwards prefix_sid into wire::Reach and peers live with FRRouting bgpd 8.4.4 over [::1]:1790, plus active-active 2-spine SRv6 ECMP (docs/SRV6_FABRIC_PROOF.md).",
    code: `# 1. Real boxd-sh/virtax v0.1.26 fabric/ EVPN BGP patch (27,541 B):
cargo test -p virtax-fabric --lib -> ok. 208 passed; 0 failed; 4 ignored (26.30s)
  2-speaker TCP FSM asserts r.prefix_sid == Some(sid)

# 2. Live external FRRouting bgpd 8.4.4 peering ([::1]:1790, AS 65012 <-> 65201):
*> [5]:[0]:[24]:[10.64.0.0]  10.255.0.201  65201 i  (RT:65201:100 ET:8, attrlen 128)
  valid, external, bestpath-from-AS 65201, best -> withdrawn cleanly (FRR3_DONE=0, 5.50s)

# 3. Wired eBPF classifier at_the_srv6_fabric (PerCpuArray, 13/13 BPF_PROG_TEST_RUN):
PASS [01] ipv4_bypass_tcx_next         49 ns/pkt
PASS [03] valid_2sid_srh_accept       104 ns/pkt
PASS [04] ecmp_flow_sticky_same_label  way=1 (s0=0, s1=10)
PASS [05] ecmp_64_flows_hit_both       way0=31 way1=33
PASS [10] drop_srh_last_entry_255      75 ns/pkt
PASS [12] in_kernel_failover_spine_b   way0_delta=0 way1_delta=20`,
  },
  diff: {
    label: "Upstream Diff",
    file: "patches/virtax-worker-ebpf-ipv6.patch",
    heading: "Surgical diff following Virtax's own TC classifier split.",
    note: "Copy patches/worker/ebpf/src/ndp_aya.rs to worker/ebpf/src/ndp.rs and srv6_fabric.rs to worker/ebpf/src/srv6_fabric.rs before applying. Both diffs are rebased cleanly to boxd-sh/virtax v0.1.26 (e16fa1628) and compiled into the live 67 MB virtax-worker binary.",
    code: `diff --git a/worker/ebpf/src/main.rs b/worker/ebpf/src/main.rs
index 4656d2f43..cc5cf9b29 100644
--- a/worker/ebpf/src/main.rs
+++ b/worker/ebpf/src/main.rs
@@ -24,6 +24,8 @@ mod hairpin;
 mod machine;
 mod maps;
 mod names;
+mod ndp;
+mod srv6_fabric;
 mod nodes;
 mod packet;
 mod wrap;
@@ -90,6 +92,32 @@ pub fn from_this_host(ctx: TcContext) -> i32 {
     }
 }
 
+/// Companion TCX ingress classifier for dual-stack IPv6 NDP/SLAAC/PMTUD on a Virtax tap.
+/// Attaches at \`Order::First\` ahead of \`at_the_machine\`; non-IPv6 frames return
+/// \`TC_ACT_UNSPEC\` (\`TCX_NEXT\`) and fall straight through to IPv4/ARP.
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
+}
+
+/// Companion TCX classifier validating RFC 8754 SRH headers and running
+/// flow-sticky \`MOST_WAYS = 8\` ECMP selection with PerCpuArray counters.
+#[classifier]
+pub fn at_the_srv6_fabric(ctx: TcContext) -> i32 {
+    srv6_fabric::handle_srv6(&ctx)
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
              id={`proof-tab-${key}`}
              type="button"
              role="tab"
              aria-selected={active}
              aria-controls={`proof-panel-${key}`}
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
        id={`proof-panel-${tab}`}
        role="tabpanel"
        aria-labelledby={`proof-tab-${tab}`}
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
