import Link from "next/link";
import { ArrowRight } from "@phosphor-icons/react/dist/ssr";
import { Header } from "@/components/Header";
import { Footer } from "@/components/Footer";

const PINNED_MAPS = [
  {
    name: "VX_REASONS",
    kind: "Array<u64> (20)",
    size: "8 B / slot",
    role: "Per-verdict packet telemetry (TOTAL_IPV6, REPLY_RA, REPLY_NA, PASS_DAD_NS, PASS_MLDV2, drops, MSS_CLAMPED).",
  },
  {
    name: "VX_EGRESS_CFG",
    kind: "Array<u32> (1)",
    size: "4 B",
    role: "Fail-closed mode: 0 = unset (drops), 1 = none, 2 = everything, 3 = rules.",
  },
  {
    name: "VX_EGRESS6",
    kind: "Array<Rule6> (32)",
    size: "40 B / slot",
    role: "128-bit prefix + mask + proto + allow + first/last port + active (MOST_RULES = 32).",
  },
  {
    name: "VX_NODES6",
    kind: "Array<NodePrefix6> (8)",
    size: "40 B / slot",
    role: "Cluster host prefix guard blocking machine-initiated flows to host infrastructure.",
  },
  {
    name: "VX_SRV6_WAYS",
    kind: "Array<Ways6> (1)",
    size: "324 B",
    role: "u32 count + 8 × Way6 (spine SID, egress SID, router MAC, active flag) for MOST_WAYS = 8 ECMP.",
  },
  {
    name: "VX_SRV6_STATS",
    kind: "PerCpuArray<u64> (16)",
    size: "8 B × CPUs",
    role: "Lock-free per-CPU hit/bypass/accept/drop counters summed by scripts/vx-ipv6-ctl.py via bpf(2).",
  },
];

const SID_OPTIONS = [
  {
    option: "End.DT46 (behavior 20)",
    sids: "1 SID / tenant VNI",
    bgp: "1 Route Type 5 update",
    kernel: "Needs CONFIG_NET_VRF (vrftable) — absent on 6.18.0-boxd6",
    role: "Recommended default",
    tone: "bg-[#DCEAE1] text-[#1F4E37]",
  },
  {
    option: "End.DT4 + End.DT6 (19 + 18)",
    sids: "2 SIDs / tenant VNI",
    bgp: "2 Route Type 5 updates",
    kernel: "End.DT6 works on table 254; End.DT4 fails without VRF",
    role: "Partial on 6.18-boxd6",
    tone: "bg-[#E3E0D7] text-[#3E424A]",
  },
  {
    option: "End.DT6 + End.DX4 (18 + 17)",
    sids: "2 SIDs / tenant VNI",
    bgp: "2 Route Type 5 updates",
    kernel: "Both run natively today with 0% loss & active-active ECMP",
    role: "Live lab fallback",
    tone: "bg-[#E0E6EE] text-[#263E5B]",
  },
];

const MTU_BUDGETS = [
  {
    path: "Internal Geneve (UDP/6082)",
    underlay: "1500 B",
    overhead: "50 B (20 IPv4 + 8 UDP + 8 Geneve + 14 Eth)",
    innerMtu: "1450 B",
    tcpMss: "1390 B",
    note: "1450 − 40 IPv6 − 20 TCP = 1390 B (matches RA Option 5 & MSS clamp).",
  },
  {
    path: "2-SID SRv6 Underlay",
    underlay: "1500 B",
    overhead: "80 B (40 outer IPv6 + 8 SRH + 32 for 2 SIDs)",
    innerMtu: "1420 B",
    tcpMss: "1360 B",
    note: "1420 − 40 IPv6 − 20 TCP = 1360 B — matches Virtax's public ingress default.",
  },
];

const LICENSE_ROWS = [
  {
    paths: "crates/, web/, tests/, scripts/, docs/, assets/, patches/proto/",
    license: "Apache-2.0",
    reason: "Original net-new hackathon code matching Virtax Edge license.",
  },
  {
    paths: "patches/worker/ebpf/src/{ndp,ndp_aya,ipv6_egress,srv6_fabric}.rs, virtax-worker-ebpf-ipv6.patch",
    license: "GPL-2.0-only",
    reason: "Matches upstream boxd-sh/virtax REUSE.toml for worker/ebpf/**.",
  },
  {
    paths: "patches/control/network_v6.rs, virtax-worker-network-ipv6.patch, virtax-fabric-srv6.patch",
    license: "PolyForm-Noncommercial-1.0.0 AND LicenseRef-Virtax-Small-Company-Exception",
    reason: "Unified diffs include context lines from upstream Virtax Core.",
  },
];

export default function ArchitecturePage() {
  return (
    <div className="flex min-h-[100dvh] flex-col bg-[#F8F7F4]">
      <Header />

      <main className="flex-1">
        {/* Intro */}
        <section className="border-b border-[#DDD9CF] bg-[#F8F7F4]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-20 lg:px-10">
            <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
              Systems Architecture · boxd-sh/virtax v0.1.26
            </p>
            <h1 className="font-display mt-3 max-w-[18ch] text-[clamp(36px,4.8vw,58px)] font-semibold leading-[1.03] tracking-[-0.035em] text-[#1E2024]">
              Designed to fit inside Virtax without a kernel rebuild.
            </h1>
            <p className="mt-5 max-w-[66ch] text-[16.5px] leading-[1.65] text-[#4B4E57]">
              Virtax&apos;s main tap classifier <code className="rounded bg-[#ECEAE3] px-1.5 py-0.5 font-mono text-[0.9em] text-[#1E2024]">at_the_machine</code>{" "}
              already uses 464 of 512 eBPF stack bytes. <code className="rounded bg-[#ECEAE3] px-1.5 py-0.5 font-mono text-[0.9em] text-[#1E2024]">vx-ipv6</code>{" "}
              runs as a companion TCX ingress classifier at <code className="rounded bg-[#ECEAE3] px-1.5 py-0.5 font-mono text-[0.9em] text-[#1E2024]">Order::First</code>{" "}
              with its own restart-safe <code className="rounded bg-[#ECEAE3] px-1.5 py-0.5 font-mono text-[0.9em] text-[#1E2024]">taps-v6/</code> pin directory,
              passing non-IPv6 frames straight through via <code className="rounded bg-[#ECEAE3] px-1.5 py-0.5 font-mono text-[0.9em] text-[#1E2024]">TCX_NEXT</code> in 72 ns.
            </p>
          </div>
        </section>

        {/* TCX ordering & restart recovery */}
        <section className="border-b border-[#DDD9CF] bg-[#F1EFEA]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-20 lg:px-10">
            <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
              Dataplane Placement &amp; Restart Isolation
            </p>
            <h2 className="font-display mt-3 text-[clamp(26px,3.2vw,38px)] font-semibold tracking-[-0.03em] text-[#1E2024]">
              Why taps-v6/ stays separate from taps/.
            </h2>

            <div className="mt-10 grid grid-cols-1 gap-6 lg:grid-cols-3">
              {[
                {
                  step: "01 · TCX Order::First",
                  title: "at_the_ipv6_machine",
                  pin: "/sys/fs/bpf/virtax-net/taps-v6/<tap>",
                  body: "Handles 0x86dd IPv6 (anti-spoof, inline RS→88B RA, NS→32B NA, PMTUD Type 2, MSS 1390, VX_NODES6, VX_EGRESS6). Returns TCX_NEXT for IPv4/ARP.",
                },
                {
                  step: "02 · TCX Order::Last",
                  title: "at_the_machine (stock)",
                  pin: "/sys/fs/bpf/virtax-net/taps/<tap>",
                  body: "Untouched IPv4/ARP path. Because take_the_taps() iterates taps/ on worker restart, keeping IPv6 pins in taps-v6/ prevents restart recovery collisions.",
                },
                {
                  step: "03 · Fabric Underlay",
                  title: "at_the_srv6_fabric",
                  pin: "VX_SRV6_WAYS + PerCpuArray VX_SRV6_STATS",
                  body: "Validates RFC 8754 SRH (Routing Type 4, checked_add(1) guard against last_entry=255) and runs flow-sticky MOST_WAYS = 8 ECMP selection.",
                },
              ].map((card) => (
                <div
                  key={card.title}
                  className="rounded-2xl border border-[#C9C4B8] bg-[#F8F7F4] p-6"
                >
                  <div className="font-mono text-[10.5px] uppercase tracking-[0.12em] text-[#5D626D]">
                    {card.step}
                  </div>
                  <h3 className="font-display mt-2 text-[20px] font-semibold text-[#1E2024]">
                    {card.title}
                  </h3>
                  <div className="mt-2 rounded-lg bg-[#ECEAE3] px-3 py-1.5 font-mono text-[11.5px] text-[#1E2024]">
                    {card.pin}
                  </div>
                  <p className="mt-3 text-[14px] leading-[1.65] text-[#4B4E57]">
                    {card.body}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Pinned eBPF maps */}
        <section className="border-b border-[#DDD9CF] bg-[#F8F7F4]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-20 lg:px-10">
            <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
              6 Pinned Maps (MAPS: [&amp;str; 46])
            </p>
            <h2 className="font-display mt-3 text-[clamp(26px,3.2vw,38px)] font-semibold tracking-[-0.03em] text-[#1E2024]">
              Direct Linux bpf(2) control surface — zero bpftool required.
            </h2>
            <p className="mt-3 max-w-[66ch] text-[15px] leading-[1.65] text-[#4B4E57]">
              Custom kernels such as <code className="font-mono text-[13px] text-[#1E2024]">6.18.0-boxd6</code> do not ship a matching{" "}
              <code className="font-mono text-[13px] text-[#1E2024]">linux-tools</code> package.{" "}
              <code className="font-mono text-[13px] text-[#1E2024]">scripts/vx-ipv6-ctl.py</code> talks directly to{" "}
              <code className="font-mono text-[13px] text-[#1E2024]">SYS_bpf</code> via Python <code className="font-mono text-[13px] text-[#1E2024]">ctypes</code> with strict input validation.
            </p>

            <div className="mt-8 overflow-hidden rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA]">
              <div className="overflow-x-auto">
                <table className="w-full min-w-[760px] border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[#DDD9CF] bg-[#ECEAE3] font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                      <th className="px-5 py-3.5">Map Name</th>
                      <th className="px-5 py-3.5">Type &amp; Capacity</th>
                      <th className="px-5 py-3.5">Entry Layout</th>
                      <th className="px-5 py-3.5">Purpose</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DDD9CF] bg-[#F8F7F4] text-[13.5px]">
                    {PINNED_MAPS.map((m) => (
                      <tr key={m.name} className="hover:bg-[#F1EFEA]">
                        <td className="px-5 py-3.5 font-mono text-[12.5px] font-semibold text-[#1E2024]">
                          {m.name}
                        </td>
                        <td className="px-5 py-3.5 font-mono text-[12px] text-[#4B4E57]">
                          {m.kind}
                        </td>
                        <td className="px-5 py-3.5 font-mono text-[12px] text-[#5D626D]">
                          {m.size}
                        </td>
                        <td className="px-5 py-3.5 text-[#4B4E57]">{m.role}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </section>

        {/* SRv6 End.DT46 decision & MTU math */}
        <section className="border-b border-[#DDD9CF] bg-[#F1EFEA]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-20 lg:px-10">
            <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
              SRv6 Design Tradeoff · Responding to laurci
            </p>
            <h2 className="font-display mt-3 text-[clamp(26px,3.2vw,38px)] font-semibold tracking-[-0.03em] text-[#1E2024]">
              End.DT46 default, End.DT6 + End.DX4 live fallback.
            </h2>

            <div className="mt-8 overflow-hidden rounded-2xl border border-[#DDD9CF] bg-[#F8F7F4]">
              <div className="overflow-x-auto">
                <table className="w-full min-w-[760px] border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[#DDD9CF] bg-[#ECEAE3] font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                      <th className="px-5 py-3.5">Option</th>
                      <th className="px-5 py-3.5">SIDs</th>
                      <th className="px-5 py-3.5">BGP Updates</th>
                      <th className="px-5 py-3.5">6.18.0-boxd6 Kernel</th>
                      <th className="px-5 py-3.5 text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DDD9CF] text-[13.5px]">
                    {SID_OPTIONS.map((s) => (
                      <tr key={s.option} className="hover:bg-[#F1EFEA]">
                        <td className="px-5 py-4 font-mono text-[12.5px] font-semibold text-[#1E2024]">
                          {s.option}
                        </td>
                        <td className="px-5 py-4 text-[#4B4E57]">{s.sids}</td>
                        <td className="px-5 py-4 text-[#4B4E57]">{s.bgp}</td>
                        <td className="px-5 py-4 text-[#4B4E57]">{s.kernel}</td>
                        <td className="px-5 py-4 text-right">
                          <span className={`inline-flex whitespace-nowrap rounded-md px-2.5 py-1 font-mono text-[10.5px] font-semibold ${s.tone}`}>
                            {s.role}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="mt-12 grid grid-cols-1 gap-6 md:grid-cols-2">
              {MTU_BUDGETS.map((b) => (
                <div key={b.path} className="rounded-2xl border border-[#C9C4B8] bg-[#F8F7F4] p-6">
                  <div className="font-mono text-[11px] uppercase tracking-[0.1em] text-[#5D626D]">
                    {b.path}
                  </div>
                  <div className="mt-4 flex flex-wrap items-baseline gap-6">
                    <div>
                      <div className="font-mono text-[10px] uppercase text-[#7D828D]">Inner MTU</div>
                      <div className="font-display text-[32px] font-semibold text-[#1E2024]">{b.innerMtu}</div>
                    </div>
                    <div>
                      <div className="font-mono text-[10px] uppercase text-[#7D828D]">TCP MSS</div>
                      <div className="font-display text-[32px] font-semibold text-[#1F4E37]">{b.tcpMss}</div>
                    </div>
                  </div>
                  <div className="mt-3 font-mono text-[12px] text-[#5D626D]">
                    {b.underlay} underlay − {b.overhead}
                  </div>
                  <p className="mt-2 text-[14px] leading-[1.6] text-[#4B4E57]">{b.note}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* SPDX Licensing */}
        <section className="bg-[#F8F7F4]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-20 lg:px-10">
            <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
              REUSE.toml SPDX Alignment
            </p>
            <h2 className="font-display mt-3 text-[clamp(26px,3.2vw,38px)] font-semibold tracking-[-0.03em] text-[#1E2024]">
              Clean licensing boundary matching upstream Virtax.
            </h2>

            <div className="mt-8 divide-y divide-[#DDD9CF] overflow-hidden rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA]">
              {LICENSE_ROWS.map((row) => (
                <div key={row.license} className="grid grid-cols-1 gap-3 px-6 py-5 lg:grid-cols-[1.2fr_1fr_1fr] lg:items-start">
                  <div className="font-mono text-[12px] text-[#1E2024]">{row.paths}</div>
                  <div className="font-mono text-[12px] font-semibold text-[#1F4E37]">{row.license}</div>
                  <div className="text-[13.5px] text-[#4B4E57]">{row.reason}</div>
                </div>
              ))}
            </div>

            <div className="mt-10 flex flex-wrap gap-3">
              <Link
                href="/proofs"
                className="group inline-flex items-center gap-2 rounded-full bg-[#2C3037] px-6 py-3 text-[14px] font-medium text-[#F8F7F4] transition-[background-color,transform] duration-150 hover:bg-[#1E2024] active:scale-[0.96]"
              >
                Inspect verification ledger
                <ArrowRight size={16} weight="bold" className="transition-transform group-hover:translate-x-0.5" />
              </Link>
              <Link
                href="/workspace"
                className="inline-flex items-center rounded-full border border-[#C9C4B8] bg-[#F1EFEA] px-6 py-3 text-[14px] font-medium text-[#1E2024] transition-[background-color,transform] duration-150 hover:bg-[#E3E0D7] active:scale-[0.96]"
              >
                Open interactive workspace
              </Link>
            </div>
          </div>
        </section>
      </main>

      <Footer />
    </div>
  );
}
