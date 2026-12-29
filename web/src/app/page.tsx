import Link from "next/link";
import { ArrowRight } from "@phosphor-icons/react/dist/ssr";
import { Header } from "@/components/Header";
import { Footer } from "@/components/Footer";
import { TapPreview } from "@/components/TapPreview";
import { LiveSeedBar } from "@/components/LiveSeedBar";
import { PipelineSteps } from "@/components/PipelineSteps";
import { ProofTabs } from "@/components/ProofTabs";
import { planCluster } from "@/lib/ipv6";

const EXPLAINERS = [
  {
    n: "01",
    title: "Every VM gets its own real address",
    body: "Instead of squeezing machines behind tiny IPv4 pools and NAT tables, vx-ipv6 derives a unique /128 address for every microVM deterministically from the cluster seed.",
  },
  {
    n: "02",
    title: "No shared L2 bridge between tenants",
    body: "Bridges broadcast discovery packets across neighbors. Virtax routes taps directly; vx-ipv6 answers Neighbor Discovery inline (L=0) so isolation never weakens.",
  },
  {
    n: "03",
    title: "Large transfers never silently hang",
    body: "Geneve UDP/6082 leaves 1450 bytes of room. Because IPv6 forbids mid-path fragmentation and TC eBPF lacks automatic MSS clamping, ICMPv6 Type 2 passes and MSS clamps to 1390.",
  },
];

const UPSTREAM_ROWS = [
  {
    file: "worker/ebpf/src/{main,machine}.rs",
    limit: "machine.rs drops non-IPv4; main.rs uses 464/512 B stack",
    patch: "patches/virtax-worker-ebpf-ipv6.patch",
    status: "LIVE v0.1.26",
    tone: "bg-[#DCEAE1] text-[#1F4E37]",
  },
  {
    file: "worker/network/src/network.rs",
    limit: "taps/ only; no at_the_ipv6_machine attach or taps-v6/ pin",
    patch: "patches/virtax-worker-network-ipv6.patch",
    status: "LIVE v0.1.26",
    tone: "bg-[#DCEAE1] text-[#1F4E37]",
  },
  {
    file: "worker/ebpf/src/dhcp.rs",
    limit: "Answers DHCPv4 (UDP 67/68) only",
    patch: "crates/vx-ipv6-core/src/ndp.rs",
    status: "14/14 RUST",
    tone: "bg-[#E0E6EE] text-[#263E5B]",
  },
  {
    file: "worker/ebpf/src/egress.rs",
    limit: "32-bit IPv4 masks only",
    patch: "patches/worker/ebpf/src/ipv6_egress.rs",
    status: "RUSTC OK",
    tone: "bg-[#E0E6EE] text-[#263E5B]",
  },
  {
    file: "control/bin/src/network.rs",
    limit: "Parses std::net::Ipv4Addr only",
    patch: "patches/control/network_v6.rs",
    status: "RUSTC OK",
    tone: "bg-[#E0E6EE] text-[#263E5B]",
  },
  {
    file: "machine/proto/virtax/machine/machine.proto",
    limit: "No IPv6 CIDR, link-local, or AAAA fields",
    patch: "patches/proto/ipv6_extension.proto",
    status: "SCHEMA READY",
    tone: "bg-[#E3E0D7] text-[#3E424A]",
  },
  {
    file: "fabric/src/{codec,codec/read,codec_tests,rib_tests,session_tests,speaker_tests,wire}.rs",
    limit: "No RFC 9252 SRv6 Prefix-SID (Attr 40)",
    patch: "patches/virtax-fabric-srv6.patch",
    status: "208 + FRR 8.4.4",
    tone: "bg-[#DCEAE1] text-[#1F4E37]",
  },
  {
    file: "worker/ebpf/src/fabric.rs",
    limit: "IPv4-only ECMP; no SRH Type 4 guard",
    patch: "patches/worker/ebpf/src/srv6_fabric.rs",
    status: "13/13 SRV6 BPF",
    tone: "bg-[#DCEAE1] text-[#1F4E37]",
  },
];

export default function LandingPage() {
  const sample = planCluster("virtax-prod-eu", 1, 3);

  return (
    <div className="flex min-h-[100dvh] flex-col bg-[#F8F7F4]">
      <Header />

      <main className="flex-1">
        {/* Band 1 — Split Hero in warm alabaster + stone shades */}
        <section className="border-b border-[#DDD9CF] bg-[#F8F7F4]">
          <div className="mx-auto flex w-full max-w-[1280px] flex-col justify-center px-6 py-16 lg:min-h-[calc(100dvh-64px)] lg:px-10 lg:py-20">
            <div className="grid grid-cols-1 gap-12 lg:grid-cols-[0.98fr_1.02fr] lg:items-center lg:gap-14">
              <div>
                <h1 className="enter-up font-display text-[clamp(40px,5.5vw,72px)] font-semibold leading-[1.0] tracking-[-0.04em] text-[#1E2024]">
                  Real IPv6 for every Virtax machine.
                </h1>

                <p className="enter-up enter-delay-1 mt-6 max-w-[52ch] text-[clamp(16px,1.3vw,19px)] leading-[1.6] text-[#4B4E57]">
                  Stock Virtax microVMs boot with link-local IPv6 stuck in{" "}
                  <code className="rounded bg-[#ECEAE3] px-1.5 py-0.5 font-mono text-[0.9em] text-[#1E2024]">
                    tentative
                  </code>
                  . vx-ipv6 adds RFC 4193 addressing, inline Neighbor Discovery,
                  Geneve-safe MTU 1450, and 128-bit eBPF egress — with no bridge.
                </p>

                <div className="enter-up enter-delay-2 mt-9 flex flex-wrap items-center gap-3.5">
                  <Link
                    href="/workspace"
                    className="group inline-flex items-center gap-2 rounded-full bg-[#2C3037] px-6 py-3 text-[14px] font-medium text-[#F8F7F4] transition-[background-color,transform] duration-150 ease-out hover:bg-[#1E2024] active:scale-[0.96]"
                  >
                    Open workspace
                    <ArrowRight
                      size={16}
                      weight="bold"
                      className="transition-transform duration-150 group-hover:translate-x-0.5"
                    />
                  </Link>
                  <Link
                    href="/pitch"
                    className="inline-flex items-center rounded-full border border-[#C9C4B8] bg-[#F1EFEA] px-6 py-3 text-[14px] font-medium text-[#1E2024] transition-[background-color,border-color,transform] duration-150 ease-out hover:bg-[#E3E0D7] active:scale-[0.96]"
                  >
                    Read pitch deck
                  </Link>
                </div>

                <dl className="enter-up enter-delay-3 mt-10 grid grid-cols-2 gap-x-6 gap-y-4 border-t border-[#DDD9CF] pt-6 sm:grid-cols-[1.5fr_1fr_1fr_1.15fr]">
                  <div>
                    <dt className="font-mono text-[10px] uppercase tracking-[0.12em] text-[#7D828D]">
                      Sample /48
                    </dt>
                    <dd className="mt-1 whitespace-nowrap font-mono text-[12.5px] font-semibold text-[#1E2024]">
                      {sample.clusterUla}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-mono text-[10px] uppercase tracking-[0.12em] text-[#7D828D]">
                      MTU / MSS
                    </dt>
                    <dd className="mt-1 whitespace-nowrap font-mono text-[12.5px] font-semibold text-[#1E2024]">
                      1450 / 1390 B
                    </dd>
                  </div>
                  <div>
                    <dt className="font-mono text-[10px] uppercase tracking-[0.12em] text-[#7D828D]">
                      Tests
                    </dt>
                    <dd className="mt-1 whitespace-nowrap font-mono text-[12.5px] font-semibold text-[#1E2024]">
                      18 Rust · 7 TS
                    </dd>
                  </div>
                  <div>
                    <dt className="font-mono text-[10px] uppercase tracking-[0.12em] text-[#7D828D]">
                      Kernel BPF
                    </dt>
                    <dd className="mt-1 whitespace-nowrap font-mono text-[12.5px] font-semibold text-[#1F4E37]">
                      41/41 PASS
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="enter-up enter-delay-2">
                <TapPreview />
              </div>
            </div>
          </div>
        </section>

        {/* Band 1b — Verified v0.1.26 production snapshot */}
        <section className="border-b border-[#DDD9CF] bg-[#ECEAE3]">
          <div className="mx-auto grid w-full max-w-[1280px] grid-cols-2 gap-8 px-6 py-10 md:grid-cols-4 lg:px-10">
            {[
              { stat: "67 + 36 MB", label: "Swapped v0.1.26 worker + ctl-0", sub: "Zero loader · taps-v6/ · rules 5-14" },
              { stat: "41 / 41", label: "Kernel BPF_PROG_TEST_RUN", sub: "28 IPv6 + 13 PerCpuArray SRv6" },
              { stat: "FRR 8.4.4", label: "208 Fabric + Live EVPN Peer", sub: "Reach.prefix_sid · attrlen 128" },
              { stat: "UDP / 6082", label: "Cross-VM Geneve IPv6", sub: "0% loss · mss 1390 · 133 KB SHA-256" },
            ].map((item) => (
              <div key={item.label}>
                <div className="font-display text-[clamp(26px,3vw,36px)] font-semibold tracking-[-0.03em] text-[#1E2024]">
                  {item.stat}
                </div>
                <div className="mt-1 text-[13.5px] font-medium text-[#1E2024]">
                  {item.label}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-[#5D626D]">
                  {item.sub}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Band 2 — Plain-English explainer on soft linen */}
        <section className="border-b border-[#DDD9CF] bg-[#F1EFEA]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-24 lg:px-10">
            <div className="max-w-[640px]">
              <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
                Plain-English Summary
              </p>
              <h2 className="font-display mt-3 text-[clamp(30px,3.8vw,46px)] font-semibold leading-[1.06] tracking-[-0.03em] text-[#1E2024]">
                What changes — in three sentences.
              </h2>
            </div>

            <div className="mt-12 grid grid-cols-1 gap-10 border-t border-[#DDD9CF] pt-10 md:grid-cols-3">
              {EXPLAINERS.map((item) => (
                <div key={item.n}>
                  <span className="font-mono text-[12px] text-[#7D828D]">
                    {item.n}
                  </span>
                  <h3 className="font-display mt-3 text-[20px] font-semibold tracking-[-0.02em] text-[#1E2024]">
                    {item.title}
                  </h3>
                  <p className="mt-3 text-[15px] leading-[1.65] text-[#4B4E57]">
                    {item.body}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Band 3 — Interactive RFC 4193 address anatomy */}
        <section className="border-b border-[#DDD9CF] bg-[#F8F7F4]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-24 lg:px-10">
            <div className="mb-10 max-w-[640px]">
              <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
                Interactive Addressing
              </p>
              <h2 className="font-display mt-3 text-[clamp(30px,3.8vw,46px)] font-semibold leading-[1.06] tracking-[-0.03em] text-[#1E2024]">
                One cluster seed, deterministic IPv6 everywhere.
              </h2>
            </div>
            <LiveSeedBar />
          </div>
        </section>

        {/* Band 4 — Interactive 6-stage eBPF packet pipeline */}
        <section className="border-b border-[#DDD9CF] bg-[#F1EFEA]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-24 lg:px-10">
            <div className="max-w-[680px]">
              <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
                Packet Lifecycle
              </p>
              <h2 className="font-display mt-3 text-[clamp(30px,3.8vw,46px)] font-semibold leading-[1.06] tracking-[-0.03em] text-[#1E2024]">
                Six checks on every packet leaving a VM tap.
              </h2>
            </div>
            <PipelineSteps />
          </div>
        </section>

        {/* Band 5 — Verbatim hardware & kernel receipts */}
        <section className="border-b border-[#DDD9CF] bg-[#F8F7F4]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-24 lg:px-10">
            <div className="max-w-[680px]">
              <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
                Evidence for Judges
              </p>
              <h2 className="font-display mt-3 text-[clamp(30px,3.8vw,46px)] font-semibold leading-[1.06] tracking-[-0.03em] text-[#1E2024]">
                Verbatim receipts from real hardware and Linux 6.18.
              </h2>
            </div>
            <ProofTabs />
          </div>
        </section>

        {/* Band 6 — Upstream map + reproduce + honest scope */}
        <section className="border-b border-[#DDD9CF] bg-[#F1EFEA]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-24 lg:px-10">
            <div className="max-w-[660px]">
              <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
                Upstream Integration &amp; Verification
              </p>
              <h2 className="font-display mt-3 text-[clamp(30px,3.8vw,46px)] font-semibold leading-[1.06] tracking-[-0.03em] text-[#1E2024]">
                Eight Virtax integration points mapped end-to-end.
              </h2>
            </div>

            <div className="mt-10 overflow-hidden rounded-2xl border border-[#DDD9CF] bg-[#F8F7F4]">
              <div className="overflow-x-auto">
                <table className="w-full min-w-[740px] border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[#DDD9CF] bg-[#ECEAE3] font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
                      <th className="px-5 py-3.5">Upstream Virtax File</th>
                      <th className="px-5 py-3.5">Current Limit</th>
                      <th className="px-5 py-3.5">vx-ipv6 Counterpart</th>
                      <th className="px-5 py-3.5 text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DDD9CF] text-[13.5px]">
                    {UPSTREAM_ROWS.map((row) => (
                      <tr
                        key={row.file}
                        className="transition-colors duration-150 hover:bg-[#F1EFEA]"
                      >
                        <td className="px-5 py-4 font-mono text-[12.5px] font-medium text-[#1E2024]">
                          {row.file}
                        </td>
                        <td className="px-5 py-4 text-[#5D626D]">{row.limit}</td>
                        <td className="px-5 py-4 font-mono text-[12.5px] text-[#1E2024]">
                          {row.patch}
                        </td>
                        <td className="px-5 py-4 text-right">
                          <span
                            className={`inline-flex whitespace-nowrap rounded-md px-2.5 py-1 font-mono text-[10.5px] font-semibold ${row.tone}`}
                          >
                            {row.status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="mt-12 grid grid-cols-1 gap-8 border-t border-[#DDD9CF] pt-10 lg:grid-cols-[1.15fr_0.85fr]">
              <div>
                <div className="font-mono text-[11px] uppercase tracking-[0.12em] text-[#5D626D]">
                  Reproduce locally in 60 seconds
                </div>
                <pre className="mt-3 overflow-x-auto rounded-xl border border-[#DDD9CF] bg-[#F8F7F4] p-5 font-mono text-[12.5px] leading-[1.82] text-[#1E2024]">
                  <code>{`cargo test --workspace
python tests/interop/verify_ndp_frames.py virtax-prod-eu
cd web && npm test && npm run typecheck && npm run build
sudo bash scripts/install-worker-ipv6.sh /path/to/virtax-worker
VIRTAX_API=... VIRTAX_API_KEY=... bash tests/live/verify_prod_worker_e2e.sh`}</code>
                </pre>
              </div>

              <div className="space-y-5">
                <div>
                  <div className="font-mono text-[11px] uppercase tracking-[0.12em] text-[#1F4E37]">
                    Verified
                  </div>
                  <p className="mt-1.5 text-[14.5px] leading-[1.6] text-[#3E424A]">
                    Live swapped <code className="font-mono text-[12.5px]">ctl-0</code> +{" "}
                    <code className="font-mono text-[12.5px]">worker-0</code>{" "}
                    <code className="font-mono text-[12.5px]">v0.1.26</code> (zero custom loader,
                    <code className="font-mono text-[12.5px]">taps-v6/</code> restart recovery,
                    <code className="font-mono text-[12.5px]">PIN_COUNT=2</code>), 41/41{" "}
                    <code className="font-mono text-[12.5px]">BPF_PROG_TEST_RUN</code>{" "}
                    (<code className="font-mono text-[12.5px]">PerCpuArray</code> SRv6),
                    208 <code className="font-mono text-[12.5px]">virtax-fabric</code> tests +{" "}
                    <code className="font-mono text-[12.5px]">Reach.prefix_sid</code> + external{" "}
                    <code className="font-mono text-[12.5px]">FRR 8.4.4</code> EVPN peering,
                    cross-VM Geneve on real UDP/6082 (0% loss, <code className="font-mono text-[12.5px]">mss 1390</code>,
                    133,210 B SHA-256), 18/18 Rust &amp; 7/7 TS tests.
                  </p>
                </div>
                <div className="border-t border-[#DDD9CF] pt-4">
                  <div className="font-mono text-[11px] uppercase tracking-[0.12em] text-[#5D626D]">
                    Honest scope
                  </div>
                  <p className="mt-1.5 text-[14.5px] leading-[1.6] text-[#3E424A]">
                    <code className="font-mono text-[12.5px]">ingress-0</code> stayed on{" "}
                    <code className="font-mono text-[12.5px]">0.1.23</code> (holding cluster rules at 12);
                    external BGP ran against <code className="font-mono text-[12.5px]">FRR 8.4.4</code>{" "}
                    over <code className="font-mono text-[12.5px]">[::1]:1790</code> (accepted{" "}
                    <code className="font-mono text-[12.5px]">attrlen 128</code>, CLI does not print Attr 40);
                    <code className="font-mono text-[12.5px]">modprobe vrf</code> confirmed{" "}
                    <code className="font-mono text-[12.5px]">6.18.0-boxd6</code> lacks{" "}
                    <code className="font-mono text-[12.5px]">CONFIG_NET_VRF</code> for live{" "}
                    <code className="font-mono text-[12.5px]">End.DT46</code>.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Band 7 — Built for production & judge deep-dive pages */}
        <section className="bg-[#F8F7F4]">
          <div className="mx-auto w-full max-w-[1280px] px-6 py-24 lg:px-10">
            <div className="max-w-[660px]">
              <p className="font-mono text-[11.5px] uppercase tracking-[0.14em] text-[#5D626D]">
                Production Hardening &amp; Judge Guide
              </p>
              <h2 className="font-display mt-3 text-[clamp(30px,3.8vw,46px)] font-semibold leading-[1.06] tracking-[-0.03em] text-[#1E2024]">
                Hardened beyond a prototype — explore deeper.
              </h2>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-6 md:grid-cols-2 lg:grid-cols-3">
              {[
                {
                  label: "Restart Safety",
                  title: "Separate taps-v6/ pin directory",
                  body: "take_the_taps() iterates taps/ on restart; isolating IPv6 TCX links preserves live dual-stack state across systemctl restart virtax-worker.",
                },
                {
                  label: "Zero bpftool Drift",
                  title: "Direct Linux bpf(2) operator CLI",
                  body: "scripts/vx-ipv6-ctl.py reads/writes all 6 pinned maps directly via SYS_bpf with strict proto/port validation — works on custom 6.18.0-boxd6 kernels.",
                },
                {
                  label: "Safe Rollout",
                  title: "Auto-rollback installer & PerCpuArray",
                  body: "install-worker-ipv6.sh saves .stock, checks all 6 maps + taps-v6/, and rolls back cleanly on failure. VX_SRV6_STATS uses lock-free PerCpuArray<u64>.",
                },
              ].map((item) => (
                <div
                  key={item.title}
                  className="rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA] p-6"
                >
                  <div className="font-mono text-[10.5px] uppercase tracking-[0.12em] text-[#5D626D]">
                    {item.label}
                  </div>
                  <h3 className="font-display mt-2 text-[19px] font-semibold text-[#1E2024]">
                    {item.title}
                  </h3>
                  <p className="mt-2.5 text-[14px] leading-[1.65] text-[#4B4E57]">
                    {item.body}
                  </p>
                </div>
              ))}
            </div>

            <div className="mt-10 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {[
                {
                  href: "/architecture",
                  title: "Architecture",
                  desc: "End.DT46 tradeoffs, MTU/MSS math, 6 pinned maps, SPDX split.",
                },
                {
                  href: "/proofs",
                  title: "Proofs Ledger",
                  desc: "Full v0.1.26 matrix, BPF timings, copy-paste judge commands.",
                },
                {
                  href: "/workspace",
                  title: "Workspace",
                  desc: "Interactive ULA planner, packet tracer, egress auditor, hex frames.",
                },
                {
                  href: "/pitch",
                  title: "Pitch Deck",
                  desc: "8-slide keyboard-driven overview for quick presentation.",
                },
              ].map((nav) => (
                <Link
                  key={nav.href}
                  href={nav.href}
                  className="group flex flex-col justify-between rounded-2xl border border-[#C9C4B8] bg-[#ECEAE3] p-5 transition-[background-color,transform] duration-150 hover:bg-[#E3E0D7] active:scale-[0.98]"
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="font-display text-[17px] font-semibold text-[#1E2024]">
                        {nav.title}
                      </span>
                      <ArrowRight
                        size={15}
                        weight="bold"
                        className="text-[#5D626D] transition-transform group-hover:translate-x-0.5 group-hover:text-[#1E2024]"
                      />
                    </div>
                    <p className="mt-2 text-[13.5px] leading-[1.55] text-[#4B4E57]">
                      {nav.desc}
                    </p>
                  </div>
                </Link>
              ))}
            </div>
          </div>
        </section>
      </main>

      <Footer />
    </div>
  );
}
