"use client";

import { useState } from "react";

const STAGES = [
  {
    id: "anti-spoof",
    num: "01",
    label: "Anti-Spoof",
    verdict: "ALLOW :: DAD",
    rfc: "RFC 4862 §5.4",
    upstream: "worker/ebpf/src/machine.rs",
    patch: "crates/vx-ipv6-core/src/packet.rs",
    plain:
      "Each microVM may only send traffic using its own assigned IPv6 address — except during boot, when source :: is permitted strictly for Duplicate Address Detection (DAD) probes.",
    prevents: "Stops address impersonation without stalling IPv6 interface startup.",
  },
  {
    id: "ndp",
    num: "02",
    label: "Inline NDP",
    verdict: "REPLY 32B / 88B",
    rfc: "RFC 4861 · RFC 8106",
    upstream: "worker/ebpf/src/{arp,dhcp}.rs",
    patch: "patches/worker/ebpf/src/ndp_aya.rs",
    plain:
      "The tap responds inline instead of flooding a shared L2 bridge. Guests keep their own DAD probes clean (no spoofed conflict NA), resolve fe80::1 to a 32-byte NA, and core/CLI generates an 88-byte RA (A=1, L=0, DNS fe80::1).",
    prevents: "Eliminates tentative IPv6 stalls and L2 broadcast traffic across tenants.",
  },
  {
    id: "pmtud",
    num: "03",
    label: "PMTUD & MSS",
    verdict: "PASS TYPE 2",
    rfc: "RFC 8200 · RFC 4890",
    upstream: "worker/ebpf/src/main.rs",
    patch: "crates/vx-ipv6-core/src/ndp.rs",
    plain:
      "Geneve UDP/6082 leaves 1450 bytes inside a 1500-byte underlay. Because IPv6 forbids routers from fragmenting in transit — and TC eBPF does not clamp TCP MSS automatically — ICMPv6 Type 2 passes explicitly and MSS clamps to 1390.",
    prevents: "Prevents silent hangs on TLS handshakes, image pulls, and bulk API responses.",
  },
  {
    id: "gateway",
    num: "04",
    label: "Gateway Guard",
    verdict: "DNS :53 ONLY",
    rfc: "Virtax Node Policy",
    upstream: "worker/ebpf/src/machine.rs",
    patch: "crates/vx-ipv6-core/src/packet.rs",
    plain:
      "Link-local gateway fe80::1 accepts DNS on port 53 and drops SSH, HTTP, or any other guest-to-host probe. Cluster control and worker nodes remain unreachable from tenant machines.",
    prevents: "Blocks lateral probing from untrusted VMs toward the host control plane.",
  },
  {
    id: "geneve",
    num: "05",
    label: "Geneve 6082",
    verdict: "ISOLATED",
    rfc: "RFC 8926",
    upstream: "worker/ebpf/src/maps.rs",
    patch: "patches/control/network_v6.rs",
    plain:
      "Same-network peers on the same worker travel tap-to-tap. Remote peers redirect through Virtax's Geneve UDP/6082 tunnel. Traffic aimed at any different tenant network ID is dropped immediately.",
    prevents: "Preserves multi-host tenant isolation without VLANs or bridges.",
  },
  {
    id: "egress",
    num: "06",
    label: "128-bit Egress",
    verdict: "MAX 32 RULES",
    rfc: "Fail-Closed Policy",
    upstream: "worker/ebpf/src/egress.rs",
    patch: "patches/worker/ebpf/src/ipv6_egress.rs",
    plain:
      "Outbound destinations walk up to 32 first-match 128-bit CIDR rules (MOST_RULES in Virtax / MAX_RULES in mirror). Unset policies fail closed, and missing trailing deny ::/0 catch-alls trigger an explicit warning.",
    prevents: "Stops accidental open-internet egress from incomplete allowlists.",
  },
];

export function PipelineSteps() {
  const [activeId, setActiveId] = useState(STAGES[1].id);
  const current = STAGES.find((s) => s.id === activeId) ?? STAGES[0];

  return (
    <div className="mt-12">
      <div
        role="tablist"
        aria-label="IPv6 tap pipeline stages"
        className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6"
      >
        {STAGES.map((stage) => {
          const active = stage.id === activeId;
          return (
            <button
              key={stage.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveId(stage.id)}
              className={`flex flex-col items-start rounded-xl border px-4 py-3.5 text-left transition-[background-color,border-color,color,transform] duration-150 ease-out active:scale-[0.96] ${
                active
                  ? "border-[#2C3037] bg-[#2C3037] text-[#F8F7F4]"
                  : "border-[#DDD9CF] bg-[#F8F7F4] text-[#1E2024] hover:border-[#C9C4B8] hover:bg-[#ECEAE3]"
              }`}
            >
              <span
                className={`font-mono text-[10.5px] ${
                  active ? "text-[#C9C4B8]" : "text-[#7D828D]"
                }`}
              >
                {stage.num}
              </span>
              <span className="mt-2 font-display text-[14.5px] font-semibold tracking-[-0.01em]">
                {stage.label}
              </span>
              <span
                className={`mt-1.5 font-mono text-[10px] uppercase tracking-[0.06em] ${
                  active ? "text-[#E3E0D7]" : "text-[#5D626D]"
                }`}
              >
                {stage.verdict}
              </span>
            </button>
          );
        })}
      </div>

      <div
        key={current.id}
        className="panel-enter mt-5 grid grid-cols-1 gap-8 rounded-2xl border border-[#DDD9CF] bg-[#F8F7F4] p-6 sm:p-8 lg:grid-cols-[1.45fr_1fr]"
      >
        <div>
          <div className="font-mono text-[11px] uppercase tracking-[0.12em] text-[#5D626D]">
            Stage {current.num} · {current.rfc} · {current.verdict}
          </div>
          <h3 className="font-display mt-3 text-[clamp(22px,2.4vw,28px)] font-semibold tracking-[-0.025em] text-[#1E2024]">
            {current.label}
          </h3>
          <p className="mt-3 max-w-[60ch] text-[15.5px] leading-[1.68] text-[#3E424A]">
            {current.plain}
          </p>
          <p className="mt-5 border-l-2 border-[#C9C4B8] pl-4 text-[14px] leading-[1.55] text-[#5D626D]">
            <strong className="font-semibold text-[#1E2024]">Prevents:</strong>{" "}
            {current.prevents}
          </p>
        </div>

        <div className="flex flex-col justify-center gap-5 rounded-xl border border-[#DDD9CF] bg-[#ECEAE3] p-5">
          <div>
            <div className="font-mono text-[10px] uppercase tracking-[0.12em] text-[#7D828D]">
              Upstream Virtax File
            </div>
            <code className="mt-1.5 block break-all font-mono text-[13px] font-medium text-[#1E2024]">
              {current.upstream}
            </code>
          </div>
          <div className="border-t border-[#DDD9CF] pt-4">
            <div className="font-mono text-[10px] uppercase tracking-[0.12em] text-[#7D828D]">
              vx-ipv6 Implementation
            </div>
            <code className="mt-1.5 block break-all font-mono text-[13px] font-medium text-[#1E2024]">
              {current.patch}
            </code>
          </div>
        </div>
      </div>
    </div>
  );
}
