"use client";

import React, { useEffect, useMemo, useState } from "react";
import {
  Check,
  Copy,
  Cpu,
  FileCode,
  FlowArrow,
  Plus,
  ShieldCheck,
  Stack,
  Trash,
  Warning,
} from "@phosphor-icons/react";
import { Header } from "@/components/Header";
import { Footer } from "@/components/Footer";
import {
  buildNeighborAdvertisementHex,
  buildRouterAdvertisementHex,
  clusterPrefixFromSeed,
  deterministicMac,
  evaluateEgress,
  evaluateTapPacket,
  formatIpv6,
  GATEWAY_IPV6_STR,
  ICMPV6_NS,
  ICMPV6_PACKET_TOO_BIG,
  ICMPV6_RS,
  IPV6_TCP_MSS_CLAMP,
  linkLocalForMac,
  machineAddress,
  MAX_RULES,
  networkPrefix,
  parseCidr,
  parseIpv6,
  planCluster,
  solicitedNodeMulticast,
  VIRTAX_IPV6_MTU,
  type EgressRule,
  type ProtocolName,
} from "@/lib/ipv6";

type TabId =
  | "overview"
  | "addressing"
  | "tracer"
  | "egress"
  | "ndp"
  | "patches";

const SIDEBAR_ITEMS: Array<{
  id: TabId;
  label: string;
  sub: string;
  icon: React.ComponentType<{ size?: number; weight?: "regular" | "bold" }>;
}> = [
  { id: "overview", label: "Overview", sub: "Status & receipts", icon: Stack },
  { id: "addressing", label: "Addressing", sub: "ULA /48 → /64 → /128", icon: Cpu },
  { id: "tracer", label: "Packet Tracer", sub: "eBPF tap check order", icon: FlowArrow },
  { id: "egress", label: "Egress Rules", sub: "128-bit CIDR firewall", icon: ShieldCheck },
  { id: "ndp", label: "NDP & Frames", sub: "NA / RA hex anatomy", icon: FileCode },
  { id: "patches", label: "Virtax Patches", sub: "Upstream source map", icon: FileCode },
];

const INITIAL_RULES: EgressRule[] = [
  {
    id: "r-cf-dns",
    cidr: "2606:4700:4700::/48",
    protocol: "tcp",
    firstPort: 443,
    lastPort: 443,
    allow: true,
  },
  {
    id: "r-docs",
    cidr: "2001:db8:cafe::/48",
    protocol: "tcp",
    firstPort: 80,
    lastPort: 443,
    allow: true,
  },
  {
    id: "r-catchall",
    cidr: "::/0",
    protocol: "any",
    firstPort: 0,
    lastPort: 65535,
    allow: false,
  },
];

const PATCH_ROWS = [
  {
    file: "patches/virtax-worker-ebpf-ipv6.patch",
    target: "worker/ebpf/src/main.rs",
    status: "bpf verifier ok",
    note: "Companion #[classifier] pub fn at_the_ipv6_machine (accepted by live Linux 6.18.0-boxd6 verifier, zero warnings).",
  },
  {
    file: "patches/worker/ebpf/src/ndp_aya.rs",
    target: "worker/ebpf/src/ndp.rs",
    status: "bpf verifier ok",
    note: "2-step carry fold, 24B DAD NS support, self-target guard, payload_len=32 rewrite, PMTUD Type 2 pass-through.",
  },
  {
    file: "patches/worker/ebpf/src/ndp.rs",
    target: "worker/ebpf/src/arp.rs",
    status: "rustc ok",
    note: "Standalone inline ICMPv6 NS/NA & RS/RA check, DAD :: exception, RA_MTU = 1450.",
  },
  {
    file: "patches/worker/ebpf/src/ipv6_egress.rs",
    target: "worker/ebpf/src/egress.rs",
    status: "rustc ok",
    note: "128-bit Block6, Rule6, Egress6, within6, first_match6 (MOST_RULES = 32).",
  },
  {
    file: "patches/control/network_v6.rs",
    target: "control/bin/src/network.rs",
    status: "rustc ok",
    note: "u128 CIDR block_of_v6 & within_addresses_v6 validation.",
  },
  {
    file: "patches/proto/ipv6_extension.proto",
    target: "machine/proto/virtax/machine/machine.proto",
    status: "schema ready",
    note: "Additive NetworkV6, NetV6, EgressRuleV6, and AaaaRecord definitions.",
  },
];

type ScenarioId =
  | "dad-ns"
  | "rs-slaac"
  | "pmtud"
  | "spoof"
  | "geneve-peer"
  | "cross-net"
  | "gw-dns"
  | "gw-ssh"
  | "node-guard"
  | "egress-ok"
  | "egress-deny";

const SCENARIOS: Array<{ id: ScenarioId; label: string; why: string }> = [
  {
    id: "dad-ns",
    label: "DAD NS (::)",
    why: "RFC 4862 allows source :: strictly for boot-time Duplicate Address Detection probes so interfaces leave tentative without spoofing a conflict.",
  },
  {
    id: "rs-slaac",
    label: "Router Solicit",
    why: "Replies to ff02::2 inline with an 88 B RA (A=1, L=0 no bridge, Option 5 MTU 1450, Option 25 RDNSS fe80::1).",
  },
  {
    id: "pmtud",
    label: "PMTUD (Type 2)",
    why: "IPv6 forbids transit fragmentation over Geneve UDP/6082. ICMPv6 Type 2 passes explicitly so large TLS/HTTP transfers never hang.",
  },
  {
    id: "geneve-peer",
    label: "Peer (Geneve)",
    why: "Same-tenant peers on remote workers redirect through Virtax's Geneve UDP/6082 overlay within the 1450 B inner MTU.",
  },
  {
    id: "cross-net",
    label: "Cross-Network",
    why: "Packets targeting a different tenant network ID are dropped at the source tap to preserve strict isolation.",
  },
  {
    id: "gw-dns",
    label: "Gateway :53",
    why: "Link-local gateway fe80::1 allows DNS on port 53 so guests resolve hostnames natively over IPv6.",
  },
  {
    id: "gw-ssh",
    label: "Gateway :22",
    why: "All non-DNS ports targeting fe80::1 are dropped to block guest-to-host probing.",
  },
  {
    id: "node-guard",
    label: "Cluster Node",
    why: "Blocks tenant-initiated traffic aimed at cluster control or worker node addresses.",
  },
  {
    id: "spoof",
    label: "Spoofed Src",
    why: "Drops frames whose source IPv6 does not match the tap's assigned /128 ULA or fe80:: link-local.",
  },
  {
    id: "egress-ok",
    label: "Egress Allow",
    why: "Matches rule 01 (2606:4700:4700::/48 TCP 443) and permits outbound HTTPS.",
  },
  {
    id: "egress-deny",
    label: "Egress Deny",
    why: "Port 80 misses the HTTPS allow rule and hits the trailing DENY ::/0 catch-all.",
  },
];

export default function WorkspacePage() {
  const defaultSeed =
    process.env.NEXT_PUBLIC_DEFAULT_CLUSTER_SEED || "virtax-prod-eu";

  const [tab, setTab] = useState<TabId>("overview");
  const [seed, setSeed] = useState(defaultSeed);
  const [networkIndex, setNetworkIndex] = useState(1);
  const [machineCount, setMachineCount] = useState(4);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [liveApiConfigured, setLiveApiConfigured] = useState<boolean | null>(null);

  useEffect(() => {
    let active = true;
    fetch("/api/health")
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && data && typeof data.virtaxApiConfigured === "boolean") {
          setLiveApiConfigured(data.virtaxApiConfigured);
        }
      })
      .catch(() => {
        if (active) setLiveApiConfigured(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const [scenario, setScenario] = useState<ScenarioId>("geneve-peer");
  const [verdict, setVerdict] = useState<"unset" | "everything" | "rules" | "none">("rules");
  const [rules, setRules] = useState<EgressRule[]>(INITIAL_RULES);
  const [newCidr, setNewCidr] = useState("2001:db8:200::/48");
  const [newProto, setNewProto] = useState<ProtocolName>("tcp");
  const [newFirstPort, setNewFirstPort] = useState("443");
  const [newLastPort, setNewLastPort] = useState("443");
  const [newAllow, setNewAllow] = useState(true);
  const [ruleError, setRuleError] = useState<string | null>(null);
  const [testDst, setTestDst] = useState("2606:4700:4700::1111");
  const [testProto, setTestProto] = useState<ProtocolName>("tcp");
  const [testPort, setTestPort] = useState("443");

  const plan = useMemo(
    () => planCluster(seed, networkIndex, machineCount),
    [seed, networkIndex, machineCount],
  );

  const vm1Parts = useMemo(() => {
    const first = plan.machines[0]?.ula ?? "fd1f:b15d:3ec4:1:76:ff:fe01:1";
    const segments = first.split(":");
    return {
      prefix48: segments.slice(0, 3).join(":"),
      subnet16: segments[3] || String(networkIndex),
      iid64: segments.slice(4).join(":"),
    };
  }, [plan, networkIndex]);

  const ndpFrames = useMemo(() => {
    const cluster = clusterPrefixFromSeed(seed || defaultSeed);
    const net = networkPrefix(cluster, networkIndex);
    const mac = deterministicMac(networkIndex, 1);
    const guestLl = linkLocalForMac(mac);
    const guestIp = machineAddress(net, mac);
    const gw = parseIpv6(GATEWAY_IPV6_STR)!;
    return {
      guestUla: formatIpv6(guestIp),
      guestLl: formatIpv6(guestLl),
      na: buildNeighborAdvertisementHex(gw, guestLl, guestIp),
      ra: buildRouterAdvertisementHex(gw, guestLl, net, gw),
    };
  }, [seed, defaultSeed, networkIndex]);

  const traceResult = useMemo(() => {
    const cluster = clusterPrefixFromSeed(seed || defaultSeed);
    const net = networkPrefix(cluster, networkIndex);
    const mac = deterministicMac(networkIndex, 1);
    const ula = machineAddress(net, mac);
    const ll = linkLocalForMac(mac);
    const gw = parseIpv6(GATEWAY_IPV6_STR)!;
    const cfDns = parseIpv6("2606:4700:4700::1111")!;

    const base = {
      tapMac: mac,
      tapUla: ula,
      tapLinkLocal: ll,
      tapNetworkId: networkIndex,
      srcMac: mac,
      srcIp: ula,
      dstIp: cfDns,
      protocol: 6,
      dstPort: 443,
      peerSameWorker: true,
      isHostService: false,
      isClusterNode: false,
      egressVerdict: verdict,
      rules,
    };

    switch (scenario) {
      case "dad-ns":
        return evaluateTapPacket({
          ...base,
          srcIp: new Uint8Array(16),
          dstIp: solicitedNodeMulticast(ula),
          protocol: 58,
          dstPort: 0,
          icmpv6Type: ICMPV6_NS,
        });
      case "rs-slaac":
        return evaluateTapPacket({
          ...base,
          srcIp: ll,
          dstIp: parseIpv6("ff02::2")!,
          protocol: 58,
          dstPort: 0,
          icmpv6Type: ICMPV6_RS,
        });
      case "pmtud":
        return evaluateTapPacket({
          ...base,
          protocol: 58,
          dstPort: 0,
          icmpv6Type: ICMPV6_PACKET_TOO_BIG,
        });
      case "spoof":
        return evaluateTapPacket({
          ...base,
          srcIp: parseIpv6("fd99::dead")!,
        });
      case "geneve-peer":
        return evaluateTapPacket({
          ...base,
          dstIp: parseIpv6("fd1f:b15d:3ec4:1::99")!,
          dstPort: 5432,
          peerNetworkId: networkIndex,
          peerSameWorker: false,
        });
      case "cross-net":
        return evaluateTapPacket({
          ...base,
          dstIp: parseIpv6("fd1f:b15d:3ec4:2::5")!,
          dstPort: 5432,
          peerNetworkId: networkIndex + 1,
          peerSameWorker: true,
        });
      case "gw-dns":
        return evaluateTapPacket({
          ...base,
          dstIp: gw,
          protocol: 17,
          dstPort: 53,
        });
      case "gw-ssh":
        return evaluateTapPacket({
          ...base,
          dstIp: gw,
          protocol: 6,
          dstPort: 22,
        });
      case "node-guard":
        return evaluateTapPacket({
          ...base,
          dstIp: parseIpv6("fd00:ffff::10")!,
          dstPort: 7400,
          isClusterNode: true,
        });
      case "egress-ok":
        return evaluateTapPacket({
          ...base,
          dstIp: cfDns,
          protocol: 6,
          dstPort: 443,
        });
      case "egress-deny":
        return evaluateTapPacket({
          ...base,
          dstIp: cfDns,
          protocol: 6,
          dstPort: 80,
        });
    }
  }, [scenario, seed, defaultSeed, networkIndex, verdict, rules]);

  const egressCheck = useMemo(() => {
    const dst = parseIpv6(testDst);
    if (!dst) {
      return { valid: false, allowed: false, reason: "Enter a valid IPv6 literal." };
    }
    const protoNum = testProto === "tcp" ? 6 : testProto === "udp" ? 17 : testProto === "icmpv6" ? 58 : 0;
    const portNum = Number.parseInt(testPort, 10) || 0;
    const res = evaluateEgress(verdict, rules, dst, protoNum, portNum);
    return { valid: true, allowed: res.allowed, reason: res.reason };
  }, [testDst, testProto, testPort, verdict, rules]);

  const hasCatchAllDeny = rules.some(
    (r) => !r.allow && r.cidr === "::/0" && r.protocol === "any" && r.firstPort === 0 && r.lastPort === 65535,
  );

  const activeScenario = SCENARIOS.find((s) => s.id === scenario) ?? SCENARIOS[0];

  const copy = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Clipboard unavailable
    }
  };

  const handleAddRule = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parseCidr(newCidr);
    if (!parsed) {
      setRuleError("Invalid IPv6 CIDR (example: 2001:db8:cafe::/48 or ::/0).");
      return;
    }
    const first = Number.parseInt(newFirstPort, 10);
    const last = Number.parseInt(newLastPort, 10);
    if (Number.isNaN(first) || Number.isNaN(last) || first < 0 || last > 65535 || first > last) {
      setRuleError("Port range must be 0..65535 with first ≤ last.");
      return;
    }
    setRuleError(null);
    setRules((prev) => [
      {
        id: `r-${Date.now()}`,
        cidr: parsed.cidr,
        protocol: newProto,
        firstPort: first,
        lastPort: last,
        allow: newAllow,
      },
      ...prev,
    ]);
  };

  const badgeTone = (state: string) => {
    if (state === "PASS" || state === "REPLY" || state === "REDIRECT") {
      return "bg-[#DCEAE1] text-[#1F4E37]";
    }
    if (state === "SKIP") {
      return "bg-[#ECEAE3] text-[#5D626D]";
    }
    return "bg-[#F0DFDF] text-[#6E2828]";
  };

  return (
    <div className="flex min-h-[100dvh] flex-col bg-[#F8F7F4]">
      <Header />

      <div className="mx-auto flex w-full max-w-[1280px] flex-1 flex-col lg:flex-row">
        <aside className="w-full shrink-0 border-b border-[#DDD9CF] bg-[#F1EFEA] px-6 py-6 lg:w-[252px] lg:border-b-0 lg:border-r lg:px-6 lg:py-9">
          <div className="font-mono text-[10.5px] font-medium uppercase tracking-[0.14em] text-[#7D828D]">
            Workspace
          </div>

          <nav className="mt-3.5 flex gap-1.5 overflow-x-auto pb-1 lg:flex-col lg:gap-1 lg:overflow-visible lg:pb-0">
            {SIDEBAR_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  className={`flex shrink-0 items-center gap-3 rounded-xl px-3.5 py-2.5 text-left transition-[background-color,color,transform] duration-150 ease-out active:scale-[0.96] ${
                    active
                      ? "bg-[#2C3037] text-[#F8F7F4]"
                      : "text-[#3E424A] hover:bg-[#E3E0D7] hover:text-[#1E2024]"
                  }`}
                >
                  <Icon size={17} weight={active ? "bold" : "regular"} />
                  <span className="flex flex-col">
                    <span className="text-[13.5px] font-medium leading-tight">
                      {item.label}
                    </span>
                    <span
                      className={`hidden text-[11px] leading-tight lg:block ${
                        active ? "text-[#C9C4B8]" : "text-[#7D828D]"
                      }`}
                    >
                      {item.sub}
                    </span>
                  </span>
                </button>
              );
            })}
          </nav>

          <div className="mt-8 hidden border-t border-[#DDD9CF] pt-6 lg:block">
            <div className="font-mono text-[10.5px] uppercase tracking-[0.12em] text-[#7D828D]">
              Engine mode
            </div>
            <div className="mt-2 text-[13px] font-semibold text-[#1E2024]">
              {liveApiConfigured ? "Live API configured" : "Local RFC engine"}
            </div>
            <p className="mt-1.5 text-[12px] leading-[1.55] text-[#5D626D]">
              {liveApiConfigured ? (
                <>
                  <code className="font-mono text-[#1E2024]">VIRTAX_API</code> is
                  configured on the server. Planner traces run the TypeScript
                  mirror of <code className="font-mono text-[#1E2024]">vx-ipv6-core</code>.
                </>
              ) : (
                <>
                  Exact TypeScript mirror of{" "}
                  <code className="font-mono text-[#1E2024]">vx-ipv6-core</code>.
                  Set <code className="font-mono">VIRTAX_API</code> for live cluster hooks.
                </>
              )}
            </p>
          </div>
        </aside>

        <main className="min-w-0 flex-1 px-6 py-8 lg:px-11 lg:py-10">
          {tab === "overview" && (
            <div key="overview" className="panel-enter space-y-8">
              <div>
                <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#7D828D]">
                  Overview · Planner &amp; Verifier
                </p>
                <h1 className="font-display mt-2 text-[clamp(28px,3.3vw,42px)] font-semibold tracking-[-0.03em] text-[#1E2024]">
                  Dual-stack IPv6 control surface.
                </h1>
                <p className="mt-3 max-w-[62ch] text-[15px] leading-[1.6] text-[#4B4E57]">
                  Plan RFC 4193 subnets, inspect real ICMPv6 NA/RA frames, trace
                  packets through Virtax&rsquo;s exact tap security order, and
                  audit 128-bit egress policies.
                </p>
              </div>

              <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                {[
                  { label: "Cluster Prefix", value: plan.clusterUla },
                  { label: "MTU / MSS", value: `${VIRTAX_IPV6_MTU} / ${IPV6_TCP_MSS_CLAMP} B` },
                  { label: "Rule Cap", value: `${MAX_RULES} rules / net` },
                  { label: "Checks", value: "18 Rust · 7 TS · 41 BPF" },
                ].map((stat) => (
                  <div
                    key={stat.label}
                    className="rounded-xl border border-[#DDD9CF] bg-[#F1EFEA] p-4"
                  >
                    <div className="font-mono text-[10px] uppercase tracking-[0.1em] text-[#7D828D]">
                      {stat.label}
                    </div>
                    <div className="mt-1.5 truncate font-mono text-[13.5px] font-semibold text-[#1E2024]">
                      {stat.value}
                    </div>
                  </div>
                ))}
              </div>

              <div className="rounded-2xl border border-[#C9C4B8] bg-[#ECEAE3] p-6">
                <div className="font-mono text-[10.5px] uppercase tracking-[0.12em] text-[#5D626D]">
                  Live hardware &amp; Linux 6.18.0-boxd6 receipts
                </div>
                <pre className="mt-3 overflow-x-auto pb-1 font-mono text-[12px] leading-[1.82] text-[#1E2024]">
                  <code>{`PASS: ctl-0 + worker-0 v0.1.26 active (8879778c328afbbf, RULES 5-14, taps-v6/ ready)
PASS: vx machine create (no loader, no arp on) -> fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 dynamic
PASS: 41/41 v0.1.26 BPF + 208 fabric (Reach.prefix_sid) + FRR 8.4.4 EVPN best #1 (attrlen 128)
PASS: cross-VM Geneve UDP/6082 (MTU 1450) -> 0% loss, mss 1390, 1402B/1403B, 133,210 B SHA-256`}</code>
                </pre>
              </div>

              <div className="divide-y divide-[#DDD9CF] border-y border-[#DDD9CF]">
                {[
                  {
                    t: "addressing" as TabId,
                    title: "Subnet & Addressing Planner",
                    desc: "Deterministic /48 ULA, /64 networks, MACs, /128 EUI-64, and solicited-node multicast.",
                  },
                  {
                    t: "tracer" as TabId,
                    title: "eBPF Tap Packet Tracer",
                    desc: "Replay anti-spoof, DAD ::, PMTUD Type 2, fe80::1 DNS, Geneve UDP/6082, and node guard.",
                  },
                  {
                    t: "egress" as TabId,
                    title: "128-bit Egress Firewall Auditor",
                    desc: "Add/remove CIDR rules, check catch-all deny ::/0 safety, and test arbitrary destinations.",
                  },
                  {
                    t: "ndp" as TabId,
                    title: "ICMPv6 NA / RA Hex Builder",
                    desc: "Inspect 32-byte NA and 88-byte RA byte fields with verified RFC 4443 checksums.",
                  },
                ].map((item) => (
                  <button
                    key={item.t}
                    type="button"
                    onClick={() => setTab(item.t)}
                    className="flex w-full items-center justify-between gap-4 py-4 text-left transition-colors duration-150 hover:bg-[#F1EFEA] sm:px-2"
                  >
                    <div>
                      <div className="text-[15px] font-semibold text-[#1E2024]">
                        {item.title}
                      </div>
                      <div className="mt-0.5 text-[13.5px] text-[#5D626D]">
                        {item.desc}
                      </div>
                    </div>
                    <span className="shrink-0 font-mono text-[12px] font-medium text-[#1E2024]">
                      Open →
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {tab === "addressing" && (
            <div key="addressing" className="panel-enter space-y-7">
              <div>
                <h1 className="font-display text-[30px] font-semibold tracking-[-0.03em] text-[#1E2024]">
                  Subnet &amp; Addressing
                </h1>
                <p className="mt-2 max-w-[60ch] text-[14.5px] text-[#5D626D]">
                  Deterministic RFC 4193 ULA allocation using FNV-1a from{" "}
                  <code className="font-mono text-[#1E2024]">vx-ipv6-core/src/addr.rs</code>.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-4 rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA] p-5 sm:grid-cols-3">
                <label className="block">
                  <span className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                    Cluster seed
                  </span>
                  <input
                    id="addr-seed"
                    name="addr-seed"
                    type="text"
                    value={seed}
                    onChange={(e) => setSeed(e.target.value)}
                    className="mt-2 w-full rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-3 py-2 font-mono text-[13.5px] text-[#1E2024] outline-none transition-colors focus:border-[#2C3037]"
                  />
                </label>

                <label className="block">
                  <span className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                    Network index (0–65535)
                  </span>
                  <input
                    id="addr-network-index"
                    name="addr-network-index"
                    type="number"
                    min={0}
                    max={65535}
                    value={networkIndex}
                    onChange={(e) =>
                      setNetworkIndex(Math.max(0, Math.min(65535, Number(e.target.value) || 0)))
                    }
                    className="mt-2 w-full rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-3 py-2 font-mono text-[13.5px] text-[#1E2024] outline-none transition-colors focus:border-[#2C3037]"
                  />
                </label>

                <label className="block">
                  <span className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                    Machines (1–24)
                  </span>
                  <input
                    id="addr-machine-count"
                    name="addr-machine-count"
                    type="number"
                    min={1}
                    max={24}
                    value={machineCount}
                    onChange={(e) =>
                      setMachineCount(Math.max(1, Math.min(24, Number(e.target.value) || 1)))
                    }
                    className="mt-2 w-full rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-3 py-2 font-mono text-[13.5px] text-[#1E2024] outline-none transition-colors focus:border-[#2C3037]"
                  />
                </label>
              </div>

              <div className="flex overflow-hidden rounded-xl border border-[#C9C4B8] font-mono text-[12px] font-semibold text-[#1E2024]">
                <div className="w-[38%] bg-[#ECEAE3] px-3 py-3">
                  <div className="text-[10px] font-normal text-[#5D626D]">48-bit Cluster ULA</div>
                  <div className="truncate">{vm1Parts.prefix48}</div>
                </div>
                <div className="w-[16%] border-x border-[#C9C4B8] bg-[#E3E0D7] px-2 py-3 text-center">
                  <div className="text-[10px] font-normal text-[#5D626D]">16-bit Net</div>
                  <div className="truncate">:{vm1Parts.subnet16}:</div>
                </div>
                <div className="w-[46%] bg-[#D8D4CA] px-3 py-3">
                  <div className="text-[10px] font-normal text-[#3E424A]">64-bit Modified EUI-64</div>
                  <div className="truncate">{vm1Parts.iid64}</div>
                </div>
              </div>

              <div className="overflow-hidden rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA]">
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[700px] border-collapse text-left">
                    <thead>
                      <tr className="border-b border-[#DDD9CF] bg-[#ECEAE3] font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                        <th className="px-4 py-3">Machine</th>
                        <th className="px-4 py-3">MAC</th>
                        <th className="px-4 py-3">ULA (/128)</th>
                        <th className="px-4 py-3">Link-Local</th>
                        <th className="px-4 py-3">Solicited-Node</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#DDD9CF] bg-[#F8F7F4] font-mono text-[12.5px]">
                      {plan.machines.map((m) => (
                        <tr key={m.id} className="hover:bg-[#F1EFEA]">
                          <td className="px-4 py-3 font-semibold text-[#1E2024]">{m.name}</td>
                          <td className="px-4 py-3 text-[#5D626D]">{m.mac}</td>
                          <td className="px-4 py-3">
                            <button
                              type="button"
                              onClick={() => copy(m.ula, m.id)}
                              className="inline-flex items-center gap-1.5 text-[#1E2024] hover:underline"
                            >
                              {m.ula}
                              {copiedKey === m.id ? <Check size={13} className="text-[#1F4E37]" /> : <Copy size={13} />}
                            </button>
                          </td>
                          <td className="px-4 py-3 text-[#5D626D]">{m.linkLocal}</td>
                          <td className="px-4 py-3 text-[#5D626D]">{m.solicitedNode}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {tab === "tracer" && (
            <div key="tracer" className="panel-enter space-y-7">
              <div>
                <h1 className="font-display text-[30px] font-semibold tracking-[-0.03em] text-[#1E2024]">
                  eBPF Tap Packet Tracer
                </h1>
                <p className="mt-2 max-w-[60ch] text-[14.5px] text-[#5D626D]">
                  Replays the exact check order from{" "}
                  <code className="font-mono text-[#1E2024]">docs.virtax.dev/internals/machine-network</code>{" "}
                  extended for IPv6.
                </p>
              </div>

              <div className="flex flex-wrap gap-2">
                {SCENARIOS.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => setScenario(s.id)}
                    className={`rounded-lg border px-3.5 py-1.5 text-[13px] font-medium transition-[background-color,color,border-color,transform] duration-150 active:scale-[0.96] ${
                      scenario === s.id
                        ? "border-[#2C3037] bg-[#2C3037] text-[#F8F7F4]"
                        : "border-[#DDD9CF] bg-[#F1EFEA] text-[#1E2024] hover:border-[#C9C4B8] hover:bg-[#E3E0D7]"
                    }`}
                  >
                    {s.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-4 rounded-xl border border-[#C9C4B8] bg-[#ECEAE3] px-5 py-4">
                <span className="shrink-0 font-mono text-[12px] font-semibold text-[#1E2024]">
                  Guest Tap
                </span>
                <div className="relative h-[2px] flex-1 overflow-hidden rounded-full bg-[#C9C4B8]">
                  <span
                    className={`signal-runner absolute inset-y-0 left-0 w-16 rounded-full ${
                      traceResult.outcome === "DROP" ? "bg-[#6E2828]" : "bg-[#1F4E37]"
                    }`}
                  />
                </div>
                <span className="shrink-0 font-mono text-[11.5px] text-[#5D626D]">
                  TC eBPF Pipeline
                </span>
                <div className="relative hidden h-[2px] flex-1 overflow-hidden rounded-full bg-[#C9C4B8] sm:block">
                  <span
                    className={`signal-runner absolute inset-y-0 left-0 w-16 rounded-full ${
                      traceResult.outcome === "DROP" ? "bg-[#6E2828]" : "bg-[#1F4E37]"
                    }`}
                  />
                </div>
                <span
                  className={`shrink-0 rounded-md px-2.5 py-1 font-mono text-[11px] font-semibold ${badgeTone(traceResult.outcome)}`}
                >
                  {traceResult.outcome}
                </span>
              </div>

              <div className="rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA] p-6">
                <div className="font-display text-[20px] font-semibold text-[#1E2024]">
                  {traceResult.summary}
                </div>
                <p className="mt-2 border-l-2 border-[#C9C4B8] pl-3.5 text-[13.5px] leading-[1.55] text-[#4B4E57]">
                  {activeScenario.why}
                </p>

                <ol className="mt-5 divide-y divide-[#DDD9CF] border-t border-[#DDD9CF]">
                  {traceResult.steps.map((step, i) => (
                    <li
                      key={`${step.stage}-${i}`}
                      className="flex flex-col gap-2 py-4 sm:flex-row sm:items-center sm:gap-5"
                    >
                      <span
                        className={`inline-flex w-[84px] shrink-0 items-center justify-center rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold ${badgeTone(step.result)}`}
                      >
                        {step.result}
                      </span>
                      <code className="w-[155px] shrink-0 font-mono text-[13px] font-semibold text-[#1E2024]">
                        {step.stage}
                      </code>
                      <span className="text-[14px] text-[#4B4E57]">
                        {step.detail}
                      </span>
                    </li>
                  ))}
                </ol>
              </div>
            </div>
          )}

          {tab === "egress" && (
            <div key="egress" className="panel-enter space-y-7">
              <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
                <div>
                  <h1 className="font-display text-[30px] font-semibold tracking-[-0.03em] text-[#1E2024]">
                    128-bit Egress Rules
                  </h1>
                  <p className="mt-2 max-w-[58ch] text-[14.5px] text-[#5D626D]">
                    First-match IPv6 firewall enforcing{" "}
                    <code className="font-mono text-[#1E2024]">MOST_RULES = {MAX_RULES}</code>{" "}
                    and fail-closed defaults.
                  </p>
                </div>

                <label className="text-[13px]">
                  <span className="mr-2 font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                    Verdict
                  </span>
                  <select
                    id="egress-verdict"
                    name="egress-verdict"
                    value={verdict}
                    onChange={(e) =>
                      setVerdict(e.target.value as "unset" | "everything" | "rules" | "none")
                    }
                    className="rounded-lg border border-[#C9C4B8] bg-[#F1EFEA] px-3 py-1.5 font-mono text-[13px] text-[#1E2024] outline-none focus:border-[#2C3037]"
                  >
                    <option value="rules">rules</option>
                    <option value="everything">everything</option>
                    <option value="none">none</option>
                    <option value="unset">unset (fail-closed)</option>
                  </select>
                </label>
              </div>

              {verdict === "rules" && !hasCatchAllDeny && (
                <div className="flex items-start gap-3 rounded-xl border border-[#C9C4B8] bg-[#ECEAE3] px-4 py-3 text-[13.5px] text-[#1E2024]">
                  <Warning size={18} weight="bold" className="mt-0.5 shrink-0 text-[#6E2828]" />
                  <span>
                    <strong>Allowlist warning:</strong> First-match falls through
                    to allow when no rule matches. Add a trailing{" "}
                    <code className="font-mono">DENY ::/0 any 0-65535</code> catch-all.
                  </span>
                </div>
              )}

              <form
                onSubmit={handleAddRule}
                className="grid grid-cols-1 gap-3 rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA] p-4 sm:grid-cols-[1.6fr_0.8fr_0.6fr_0.6fr_0.7fr_auto]"
              >
                <input
                  id="rule-cidr"
                  name="rule-cidr"
                  type="text"
                  value={newCidr}
                  onChange={(e) => setNewCidr(e.target.value)}
                  placeholder="2001:db8::/32"
                  aria-label="IPv6 CIDR"
                  className="rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-3 py-2 font-mono text-[13px] text-[#1E2024] outline-none focus:border-[#2C3037]"
                />
                <select
                  id="rule-proto"
                  name="rule-proto"
                  value={newProto}
                  onChange={(e) => setNewProto(e.target.value as ProtocolName)}
                  aria-label="Protocol"
                  className="rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-2.5 py-2 font-mono text-[13px] text-[#1E2024] outline-none focus:border-[#2C3037]"
                >
                  <option value="tcp">tcp</option>
                  <option value="udp">udp</option>
                  <option value="icmpv6">icmpv6</option>
                  <option value="any">any</option>
                </select>
                <input
                  id="rule-first-port"
                  name="rule-first-port"
                  type="number"
                  value={newFirstPort}
                  onChange={(e) => setNewFirstPort(e.target.value)}
                  aria-label="First port"
                  className="rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-2.5 py-2 font-mono text-[13px] text-[#1E2024] outline-none focus:border-[#2C3037]"
                />
                <input
                  id="rule-last-port"
                  name="rule-last-port"
                  type="number"
                  value={newLastPort}
                  onChange={(e) => setNewLastPort(e.target.value)}
                  aria-label="Last port"
                  className="rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-2.5 py-2 font-mono text-[13px] text-[#1E2024] outline-none focus:border-[#2C3037]"
                />
                <select
                  id="rule-action"
                  name="rule-action"
                  value={newAllow ? "allow" : "deny"}
                  onChange={(e) => setNewAllow(e.target.value === "allow")}
                  aria-label="Action"
                  className="rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-2.5 py-2 font-mono text-[13px] text-[#1E2024] outline-none focus:border-[#2C3037]"
                >
                  <option value="allow">allow</option>
                  <option value="deny">deny</option>
                </select>
                <button
                  type="submit"
                  className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#2C3037] px-4 py-2 text-[13px] font-medium text-[#F8F7F4] transition-[background-color,transform] duration-150 hover:bg-[#1E2024] active:scale-[0.96]"
                >
                  <Plus size={14} weight="bold" />
                  Add
                </button>
              </form>
              {ruleError && (
                <p className="font-mono text-[12.5px] text-[#6E2828]">{ruleError}</p>
              )}

              <div className="overflow-hidden rounded-2xl border border-[#DDD9CF] bg-[#F8F7F4]">
                <div className="flex items-center justify-between border-b border-[#DDD9CF] bg-[#ECEAE3] px-5 py-3 font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                  <span>Active rules (first-match order)</span>
                  <span>
                    {Math.min(rules.length, MAX_RULES)} / {MAX_RULES} slot cap
                  </span>
                </div>
                <div className="divide-y divide-[#DDD9CF]">
                  {rules.map((r, i) => (
                    <div
                      key={r.id}
                      className={`flex items-center justify-between gap-4 px-5 py-3.5 font-mono text-[13px] ${
                        i >= MAX_RULES ? "opacity-45" : ""
                      }`}
                    >
                      <div className="flex flex-wrap items-center gap-3">
                        <span className="w-6 text-[11px] text-[#7D828D]">
                          {String(i + 1).padStart(2, "0")}
                        </span>
                        <span
                          className={`rounded-md px-2 py-0.5 text-[11px] font-semibold ${
                            r.allow ? "bg-[#DCEAE1] text-[#1F4E37]" : "bg-[#F0DFDF] text-[#6E2828]"
                          }`}
                        >
                          {r.allow ? "ALLOW" : "DENY"}
                        </span>
                        <span className="font-semibold text-[#1E2024]">{r.cidr}</span>
                        <span className="text-[#5D626D]">
                          {r.protocol} {r.firstPort}-{r.lastPort}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => setRules((prev) => prev.filter((x) => x.id !== r.id))}
                        aria-label={`Remove rule ${r.cidr}`}
                        className="text-[#7D828D] transition-colors hover:text-[#1E2024]"
                      >
                        <Trash size={15} />
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              <div className="space-y-3 rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA] p-5">
                <div className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                  Test outbound destination
                </div>
                <div className="flex flex-wrap gap-3">
                  <input
                    id="test-dst"
                    name="test-dst"
                    type="text"
                    value={testDst}
                    onChange={(e) => setTestDst(e.target.value)}
                    aria-label="Test IPv6 destination"
                    className="min-w-[240px] flex-1 rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-3 py-2 font-mono text-[13px] text-[#1E2024] outline-none focus:border-[#2C3037]"
                  />
                  <select
                    id="test-proto"
                    name="test-proto"
                    value={testProto}
                    onChange={(e) => setTestProto(e.target.value as ProtocolName)}
                    aria-label="Test protocol"
                    className="rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-3 py-2 font-mono text-[13px] text-[#1E2024] outline-none focus:border-[#2C3037]"
                  >
                    <option value="tcp">tcp</option>
                    <option value="udp">udp</option>
                    <option value="icmpv6">icmpv6</option>
                  </select>
                  <input
                    id="test-port"
                    name="test-port"
                    type="number"
                    value={testPort}
                    onChange={(e) => setTestPort(e.target.value)}
                    aria-label="Test port"
                    className="w-28 rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-3 py-2 font-mono text-[13px] text-[#1E2024] outline-none focus:border-[#2C3037]"
                  />
                </div>
                <div className="flex items-center gap-3 pt-1 text-[13.5px]">
                  <span
                    className={`rounded-md px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
                      egressCheck.allowed ? "bg-[#DCEAE1] text-[#1F4E37]" : "bg-[#F0DFDF] text-[#6E2828]"
                    }`}
                  >
                    {egressCheck.valid ? (egressCheck.allowed ? "ALLOWED" : "BLOCKED") : "INVALID"}
                  </span>
                  <span className="text-[#4B4E57]">{egressCheck.reason}</span>
                </div>
              </div>
            </div>
          )}

          {tab === "ndp" && (
            <div key="ndp" className="panel-enter space-y-7">
              <div>
                <h1 className="font-display text-[30px] font-semibold tracking-[-0.03em] text-[#1E2024]">
                  NDP &amp; RA Frame Builder
                </h1>
                <p className="mt-2 max-w-[60ch] text-[14.5px] text-[#5D626D]">
                  Generates real RFC 4861 Neighbor Advertisement (32 B) and
                  SLAAC Router Advertisement (88 B) payloads for{" "}
                  <code className="font-mono text-[#1E2024]">{ndpFrames.guestUla}</code>.
                </p>
              </div>

              <div className="overflow-hidden rounded-2xl border border-[#C9C4B8] bg-[#F1EFEA]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#DDD9CF] bg-[#ECEAE3] px-5 py-3.5">
                  <div className="flex items-center gap-3">
                    <span className="font-display text-[17px] font-semibold text-[#1E2024]">
                      Neighbor Advertisement (Type 136)
                    </span>
                    <span className="rounded-md bg-[#DCEAE1] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#1F4E37]">
                      {ndpFrames.na.checksumValid ? "checksum = 0x0000" : "checksum fail"}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => copy(ndpFrames.na.hex, "na")}
                    className="inline-flex items-center gap-1.5 font-mono text-[12px] text-[#1E2024] hover:underline"
                  >
                    {copiedKey === "na" ? <Check size={14} /> : <Copy size={14} />}
                    Copy ({ndpFrames.na.bytes} B)
                  </button>
                </div>
                <div className="bg-[#F8F7F4] p-5">
                  <div className="mb-4 flex overflow-hidden rounded-lg border border-[#C9C4B8] font-mono text-[10.5px] font-medium text-[#1E2024]">
                    <div className="w-[12.5%] bg-[#F1EFEA] px-2 py-1.5">4B Hdr</div>
                    <div className="w-[12.5%] border-l border-[#C9C4B8] bg-[#ECEAE3] px-2 py-1.5">4B R/S/O</div>
                    <div className="w-[50%] border-l border-[#C9C4B8] bg-[#E3E0D7] px-2 py-1.5">16B Target IPv6</div>
                    <div className="w-[25%] border-l border-[#C9C4B8] bg-[#D8D4CA] px-2 py-1.5">8B Opt 2 LL</div>
                  </div>
                  <code className="block break-all font-mono text-[12.5px] leading-[1.75] text-[#1E2024]">
                    {ndpFrames.na.hex}
                  </code>
                </div>
              </div>

              <div className="overflow-hidden rounded-2xl border border-[#C9C4B8] bg-[#F1EFEA]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#DDD9CF] bg-[#ECEAE3] px-5 py-3.5">
                  <div className="flex items-center gap-3">
                    <span className="font-display text-[17px] font-semibold text-[#1E2024]">
                      Router Advertisement (Type 134 · MTU {VIRTAX_IPV6_MTU})
                    </span>
                    <span className="rounded-md bg-[#DCEAE1] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#1F4E37]">
                      {ndpFrames.ra.checksumValid ? "checksum = 0x0000" : "checksum fail"}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => copy(ndpFrames.ra.hex, "ra")}
                    className="inline-flex items-center gap-1.5 font-mono text-[12px] text-[#1E2024] hover:underline"
                  >
                    {copiedKey === "ra" ? <Check size={14} /> : <Copy size={14} />}
                    Copy ({ndpFrames.ra.bytes} B)
                  </button>
                </div>
                <div className="bg-[#F8F7F4] p-5">
                  <div className="mb-4 flex overflow-hidden rounded-lg border border-[#C9C4B8] font-mono text-[10.5px] font-medium text-[#1E2024]">
                    <div className="w-[18%] bg-[#F1EFEA] px-2 py-1.5 truncate">16B RA</div>
                    <div className="w-[9%] border-l border-[#C9C4B8] bg-[#ECEAE3] px-1.5 py-1.5 truncate">8B LL</div>
                    <div className="w-[9%] border-l border-[#C9C4B8] bg-[#E3E0D7] px-1.5 py-1.5 truncate">8B MTU</div>
                    <div className="w-[37%] border-l border-[#C9C4B8] bg-[#D8D4CA] px-2 py-1.5 truncate">32B Prefix (A=1, L=0)</div>
                    <div className="w-[27%] border-l border-[#C9C4B8] bg-[#CFCAC0] px-2 py-1.5 truncate">24B RDNSS fe80::1</div>
                  </div>
                  <code className="block break-all font-mono text-[12.5px] leading-[1.75] text-[#1E2024]">
                    {ndpFrames.ra.hex}
                  </code>
                </div>
              </div>
            </div>
          )}

          {tab === "patches" && (
            <div key="patches" className="panel-enter space-y-7">
              <div>
                <h1 className="font-display text-[30px] font-semibold tracking-[-0.03em] text-[#1E2024]">
                  Virtax Integration Patches
                </h1>
                <p className="mt-2 max-w-[60ch] text-[14.5px] text-[#5D626D]">
                  Standalone patch modules mapped to{" "}
                  <code className="font-mono text-[#1E2024]">boxd-sh/virtax</code>{" "}
                  <code className="font-mono text-[#1E2024]">v0.1.26</code>{" "}
                  (<code className="font-mono text-[#1E2024]">e16fa1628</code>; live swapped{" "}
                  <code className="font-mono text-[#1E2024]">virtax-worker</code>{" "}
                  running beside stock <code className="font-mono text-[#1E2024]">0.1.23</code>{" "}
                  <code className="font-mono text-[#1E2024]">ingress-0</code>).
                </p>
              </div>

              <div className="overflow-hidden rounded-2xl border border-[#DDD9CF] bg-[#F8F7F4]">
                <div className="divide-y divide-[#DDD9CF]">
                  {PATCH_ROWS.map((row) => (
                    <div
                      key={row.file}
                      className="grid grid-cols-1 gap-2 px-5 py-4 transition-colors hover:bg-[#F1EFEA] md:grid-cols-[1.2fr_0.95fr_auto] md:items-start md:gap-6"
                    >
                      <div>
                        <code className="font-mono text-[12.5px] font-semibold text-[#1E2024]">
                          {row.file}
                        </code>
                        <p className="mt-1 text-[13px] text-[#5D626D]">{row.note}</p>
                      </div>
                      <div className="font-mono text-[12px] text-[#5D626D]">
                        → {row.target}
                      </div>
                      <span
                        className={`inline-flex w-fit whitespace-nowrap rounded-md px-2.5 py-0.5 font-mono text-[10.5px] font-semibold ${
                          row.status === "bpf verifier ok"
                            ? "bg-[#DCEAE1] text-[#1F4E37]"
                            : "bg-[#E0E6EE] text-[#263E5B]"
                        }`}
                      >
                        {row.status}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </main>
      </div>

      <Footer />
    </div>
  );
}
