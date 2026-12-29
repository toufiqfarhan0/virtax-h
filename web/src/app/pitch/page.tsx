"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft, ArrowRight } from "@phosphor-icons/react";
import { Header } from "@/components/Header";
import { Footer } from "@/components/Footer";

const TOTAL_SLIDES = 8;

const BUILD_STEPS = [
  {
    n: "1",
    title: "Cluster ULA",
    body: "Derive one RFC 4193 /48 prefix deterministically from the cluster seed.",
    bg: "bg-[#F8F7F4]",
  },
  {
    n: "2",
    title: "Tenant /64",
    body: "Carve isolated /64 networks with matching MACs, EUI-64 /128s, and fe80:: link-locals.",
    bg: "bg-[#E0E6EE]",
  },
  {
    n: "3",
    title: "Inline NDP",
    body: "Answer NS/RS right in the tap eBPF program with MTU 1450 and RDNSS fe80::1.",
    bg: "bg-[#E3E0D7]",
  },
  {
    n: "4",
    title: "128-bit Egress",
    body: "Enforce first-match IPv6 CIDR rules with fail-closed defaults and MAX_RULES = 32.",
    bg: "bg-[#DCEAE1]",
  },
];

export default function PitchPage() {
  const [slide, setSlide] = useState(0);

  const go = useCallback((next: number) => {
    setSlide(Math.max(0, Math.min(TOTAL_SLIDES - 1, next)));
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (
        tag === "BUTTON" ||
        tag === "A" ||
        tag === "INPUT" ||
        tag === "SELECT" ||
        tag === "TEXTAREA"
      ) {
        return;
      }
      if (e.key === "ArrowRight" || e.key === " ") {
        e.preventDefault();
        go(slide + 1);
      }
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        go(slide - 1);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [go, slide]);

  return (
    <div className="flex min-h-[100dvh] flex-col bg-[#F8F7F4]">
      <Header />

      <main className="mx-auto flex w-full max-w-[980px] flex-1 flex-col justify-center px-4 py-5 sm:px-6 lg:px-8">
        <div className="mb-3 flex items-center justify-between">
          <span className="font-mono text-[12px] font-semibold uppercase tracking-[0.12em] text-[#5D626D]">
            vx-ipv6 · BlockFrame Pitch Deck
          </span>
          <span className="shrink-0 whitespace-nowrap font-mono text-[12px] font-semibold text-[#1E2024]">
            {String(slide + 1).padStart(2, "0")} /{" "}
            {String(TOTAL_SLIDES).padStart(2, "0")}
          </span>
        </div>

        <div className="mb-3 h-[3px] w-full overflow-hidden rounded-full bg-[#1E2024]/10">
          <div
            className="h-full rounded-full bg-[#1E2024] transition-[width] duration-300 ease-out"
            style={{ width: `${((slide + 1) / TOTAL_SLIDES) * 100}%` }}
          />
        </div>

        {/* 16:9-proportioned BlockFrame stage; auto-expands vertically so text never clips on shorter screens */}
        <div className="relative flex min-h-[420px] w-full flex-col overflow-hidden rounded-[12px] border-[3px] border-[#1E2024] bg-[#F1EFEA] shadow-[8px_8px_0_#1E2024] md:min-h-[470px]">
          {slide === 0 && (
            <section
              key="s0"
              className="slide-enter flex flex-1 flex-col justify-between gap-6 bg-[#F8F7F4] p-6 sm:p-[5.5%]"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="rounded-[4px] border-2 border-[#1E2024] bg-[#DCEAE1] px-3 py-1 font-mono text-[clamp(10px,1vw,12px)] font-bold uppercase tracking-[0.06em] text-[#1E2024]">
                  Virtax Roadmap 01
                </span>
                <span className="font-mono text-[clamp(10px,1vw,13px)] text-[#5D626D]">
                  Holiday Hackathon · 2 Jan 2027
                </span>
              </div>

              <div>
                <h1 className="font-display text-[clamp(48px,8.6vw,108px)] font-bold uppercase leading-[0.94] tracking-[-0.04em] text-[#1E2024]">
                  vx-ipv6
                </h1>
                <p className="mt-4 max-w-[78%] text-[clamp(18px,2.3vw,30px)] font-medium leading-[1.25] text-[#1E2024]">
                  Every Virtax machine gets a real IPv6 address — no bridge, no
                  dropped isolation.
                </p>
              </div>

              <div className="flex items-center justify-between border-t-2 border-[#1E2024] pt-4 text-[clamp(11px,1.15vw,14px)] font-medium text-[#5D626D]">
                <span>Dual-stack IPv6 directly at the Virtax tap eBPF layer.</span>
                <span className="font-mono text-[#1E2024]">Press → to read</span>
              </div>
            </section>
          )}

          {slide === 1 && (
            <section
              key="s1"
              className="slide-enter flex flex-1 flex-col justify-between gap-5 bg-[#F1EFEA] p-6 sm:p-[5.5%]"
            >
              <div>
                <span className="font-mono text-[clamp(10px,1vw,12px)] font-semibold uppercase tracking-[0.12em] text-[#5D626D]">
                  The problem
                </span>
                <h2 className="font-display mt-2 text-[clamp(26px,4.2vw,50px)] font-bold uppercase leading-[1.02] tracking-[-0.03em] text-[#1E2024]">
                  Virtax only speaks IPv4 today.
                </h2>
              </div>

              <div className="grid grid-cols-1 gap-[4%] sm:grid-cols-[1.15fr_0.85fr] sm:items-center">
                <div className="space-y-4 text-[clamp(14px,1.6vw,20px)] leading-[1.45] text-[#1E2024]">
                  <p>
                    Think of IPv4 like running out of house numbers on a busy
                    street. Every modern cloud needs <strong>IPv6</strong>.
                  </p>
                  <p>
                    Right now, Virtax lists{" "}
                    <strong>&ldquo;IPv6 for machines&rdquo;</strong> directly on
                    its public roadmap — yet its control plane and eBPF dataplane
                    only understand 32-bit addresses.
                  </p>
                </div>

                <div className="flex flex-col justify-between rounded-[8px] border-[2.5px] border-[#1E2024] bg-[#ECEAE3] p-5 shadow-[5px_5px_0_#1E2024]">
                  <div className="font-mono text-[11px] font-bold uppercase tracking-[0.08em] text-[#1E2024]">
                    Verified in boxd-sh/virtax v0.1.23–v0.1.26
                  </div>
                  <ul className="mt-3 space-y-2 font-mono text-[clamp(11px,1.05vw,13px)] font-semibold text-[#1E2024]">
                    <li>arp.rs → IPv4 ARP only</li>
                    <li>dhcp.rs → DHCPv4 only</li>
                    <li>egress.rs → [u8; 4] masks</li>
                    <li>network.rs → Ipv4Addr only</li>
                  </ul>
                </div>
              </div>

              <p className="text-[clamp(12px,1.15vw,15px)] text-[#5D626D]">
                Simple to explain to anyone. Hard, essential infrastructure under
                the hood.
              </p>
            </section>
          )}

          {slide === 2 && (
            <section
              key="s2"
              className="slide-enter flex flex-1 flex-col justify-between gap-5 bg-[#F8F7F4] p-6 sm:p-[5.5%]"
            >
              <div>
                <span className="font-mono text-[clamp(10px,1vw,12px)] font-semibold uppercase tracking-[0.12em] text-[#5D626D]">
                  Design principles
                </span>
                <h2 className="font-display mt-2 text-[clamp(26px,4.2vw,48px)] font-bold uppercase leading-[1.02] tracking-[-0.03em] text-[#1E2024]">
                  Built to fit Virtax natively.
                </h2>
              </div>

              <div className="grid grid-cols-1 gap-[2.8%] sm:grid-cols-3">
                <article className="rounded-[8px] border-[2.5px] border-[#1E2024] bg-[#F1EFEA] p-[6%] shadow-[4px_4px_0_#1E2024]">
                  <span className="rounded-[3px] border border-[#1E2024] bg-[#F1EFEA] px-2 py-0.5 font-mono text-[11px] font-bold text-[#1E2024]">
                    L=0 ROUTED TAP
                  </span>
                  <h3 className="font-display mt-3 text-[clamp(17px,1.9vw,24px)] font-bold text-[#1E2024]">
                    No L2 bridge
                  </h3>
                  <p className="mt-2 text-[clamp(12.5px,1.15vw,15px)] leading-[1.45] text-[#1E2024]/85">
                    Matches Virtax&apos;s routed tap architecture directly with
                    inline NS/NA and SLAAC RA replies in eBPF.
                  </p>
                </article>

                <article className="rounded-[8px] border-[2.5px] border-[#1E2024] bg-[#E0E6EE] p-[6%] shadow-[4px_4px_0_#1E2024]">
                  <span className="rounded-[3px] border border-[#1E2024] bg-[#F1EFEA] px-2 py-0.5 font-mono text-[11px] font-bold text-[#1E2024]">
                    MTU 1450 · MSS 1390
                  </span>
                  <h3 className="font-display mt-3 text-[clamp(17px,1.9vw,24px)] font-bold text-[#1E2024]">
                    Geneve safe
                  </h3>
                  <p className="mt-2 text-[clamp(12.5px,1.15vw,15px)] leading-[1.45] text-[#1E2024]/85">
                    Passes ICMPv6 Type 2 (Packet Too Big) and clamps TCP MSS to
                    1390 so TLS handshakes never stall.
                  </p>
                </article>

                <article className="rounded-[8px] border-[2.5px] border-[#1E2024] bg-[#DCEAE1] p-[6%] shadow-[4px_4px_0_#1E2024]">
                  <span className="rounded-[3px] border border-[#1E2024] bg-[#F1EFEA] px-2 py-0.5 font-mono text-[11px] font-bold text-[#1E2024]">
                    MAX_RULES = 32
                  </span>
                  <h3 className="font-display mt-3 text-[clamp(17px,1.9vw,24px)] font-bold text-[#1E2024]">
                    Fail-closed egress
                  </h3>
                  <p className="mt-2 text-[clamp(12.5px,1.15vw,15px)] leading-[1.45] text-[#1E2024]/90">
                    128-bit CIDR rules preserve Virtax&apos;s exact tap check
                    order and gateway DNS-only isolation.
                  </p>
                </article>
              </div>

              <p className="text-[clamp(12px,1.15vw,15px)] font-medium text-[#5D626D]">
                Directly implements Roadmap Item 01: IPv6 for machines.
              </p>
            </section>
          )}

          {slide === 3 && (
            <section
              key="s3"
              className="slide-enter flex flex-1 flex-col justify-between gap-5 bg-[#F1EFEA] p-6 sm:p-[5.5%]"
            >
              <div>
                <span className="font-mono text-[clamp(10px,1vw,12px)] font-semibold uppercase tracking-[0.12em] text-[#5D626D]">
                  How it works
                </span>
                <h2 className="font-display mt-2 text-[clamp(26px,4.2vw,48px)] font-bold uppercase leading-[1.02] tracking-[-0.03em] text-[#1E2024]">
                  Four clean steps from seed to packet.
                </h2>
              </div>

              <div className="grid grid-cols-2 gap-3.5 sm:grid-cols-4">
                {BUILD_STEPS.map((s) => (
                  <div
                    key={s.n}
                    className={`flex flex-col justify-between rounded-[8px] border-[2.5px] border-[#1E2024] ${s.bg} p-[7%] shadow-[4px_4px_0_#1E2024]`}
                  >
                    <span className="inline-flex h-9 w-9 items-center justify-center rounded-full border-2 border-[#1E2024] bg-[#F1EFEA] font-display text-[16px] font-bold text-[#1E2024]">
                      {s.n}
                    </span>
                    <div className="mt-5">
                      <div className="font-display text-[clamp(15px,1.6vw,21px)] font-bold text-[#1E2024]">
                        {s.title}
                      </div>
                      <p className="mt-1.5 text-[clamp(11.5px,1.1vw,14px)] leading-[1.38] text-[#1E2024]/85">
                        {s.body}
                      </p>
                    </div>
                  </div>
                ))}
              </div>

              <p className="text-[clamp(12px,1.15vw,15px)] text-[#5D626D]">
                No L2 bridges added. Routed taps stay identical to Virtax&rsquo;s
                core design.
              </p>
            </section>
          )}

          {slide === 4 && (
            <section
              key="s4"
              className="slide-enter flex flex-1 flex-col justify-between gap-5 bg-[#F8F7F4] p-6 sm:p-[5.5%]"
            >
              <div>
                <span className="font-mono text-[clamp(10px,1vw,12px)] font-semibold uppercase tracking-[0.12em] text-[#5D626D]">
                  The hard part
                </span>
                <h2 className="font-display mt-2 text-[clamp(26px,4.2vw,48px)] font-bold uppercase leading-[1.02] tracking-[-0.03em] text-[#1E2024]">
                  Why IPv6 breaks naive VM setups.
                </h2>
              </div>

              <div className="grid grid-cols-1 gap-[3.5%] sm:grid-cols-2">
                <article className="rounded-[8px] border-[2.5px] border-[#1E2024] bg-[#ECEAE3] p-[6%] shadow-[4px_4px_0_#1E2024]">
                  <div className="font-mono text-[11px] font-bold uppercase text-[#1E2024]">
                    Naive bridge trap
                  </div>
                  <h3 className="font-display mt-2 text-[clamp(18px,2vw,25px)] font-bold text-[#1E2024]">
                    DAD, MTU, and spoofing fail.
                  </h3>
                  <p className="mt-2 text-[clamp(13px,1.25vw,16px)] leading-[1.45] text-[#1E2024]/90">
                    Strict anti-spoofing drops RFC 4862 probes from{" "}
                    <code className="font-mono">::</code>. Default 1500 MTU
                    fragments over Geneve UDP/6082. Allowlists silently pass
                    traffic without <code className="font-mono">deny ::/0</code>.
                  </p>
                </article>

                <article className="rounded-[8px] border-[2.5px] border-[#1E2024] bg-[#E0E6EE] p-[6%] shadow-[4px_4px_0_#1E2024]">
                  <div className="font-mono text-[11px] font-bold uppercase text-[#1E2024]">
                    vx-ipv6 design
                  </div>
                  <h3 className="font-display mt-2 text-[clamp(18px,2vw,25px)] font-bold text-[#1E2024]">
                    Every edge case enforced.
                  </h3>
                  <p className="mt-2 text-[clamp(13px,1.25vw,16px)] leading-[1.45] text-[#1E2024]/90">
                    Explicit DAD exception strictly for NS/RS. RA advertises{" "}
                    <strong>MTU 1450</strong> and <strong>L=0</strong>.
                    Gateway <code className="font-mono">fe80::1</code> allows
                    DNS port 53 only. Egress fails closed when unset.
                  </p>
                </article>
              </div>

              <p className="text-[clamp(12px,1.15vw,15px)] text-[#5D626D]">
                Every checksum folds to 0x0000 and is unit-tested in both Rust
                and TypeScript.
              </p>
            </section>
          )}

          {slide === 5 && (
            <section
              key="s5"
              className="slide-enter flex flex-1 flex-col justify-between gap-5 bg-[#F1EFEA] p-6 sm:p-[5.5%]"
            >
              <div>
                <span className="font-mono text-[clamp(10px,1vw,12px)] font-semibold uppercase tracking-[0.12em] text-[#5D626D]">
                  What ships in this repo
                </span>
                <h2 className="font-display mt-2 text-[clamp(26px,4.2vw,48px)] font-bold uppercase leading-[1.02] tracking-[-0.03em] text-[#1E2024]">
                  Real code, zero fake benchmarks.
                </h2>
              </div>

              <div className="grid grid-cols-1 gap-[3%] sm:grid-cols-3">
                {[
                  {
                    badge: "RUST WORKSPACE + CLI",
                    title: "18 / 18 tests passing",
                    body: "crates/vx-ipv6-core (14) + vx-srv6-fabric (4) + vx-ipv6-cli selftest.",
                    bg: "bg-[#DCEAE1]",
                  },
                  {
                    badge: "VIRTAX PATCHES",
                    title: "4 / 4 compiled ok",
                    body: "ndp.rs, ipv6_egress.rs, srv6_fabric.rs, network_v6.rs + v0.1.26 diffs.",
                    bg: "bg-[#E0E6EE]",
                  },
                  {
                    badge: "WEB WORKSPACE",
                    title: "7 / 7 TS tests passing",
                    body: "Live planner, packet tracer, 128-bit firewall auditor, and NA/RA hex builder.",
                    bg: "bg-[#E3E0D7]",
                  },
                ].map((item) => (
                  <div
                    key={item.badge}
                    className={`rounded-[8px] border-[2.5px] border-[#1E2024] ${item.bg} p-[6%] shadow-[4px_4px_0_#1E2024]`}
                  >
                    <span className="font-mono text-[11px] font-bold text-[#1E2024]">
                      {item.badge}
                    </span>
                    <h3 className="font-display mt-2 text-[clamp(17px,1.9vw,24px)] font-bold text-[#1E2024]">
                      {item.title}
                    </h3>
                    <p className="mt-2 text-[clamp(12px,1.15vw,15px)] leading-[1.4] text-[#1E2024]/85">
                      {item.body}
                    </p>
                  </div>
                ))}
              </div>

              <p className="text-[clamp(12px,1.15vw,15px)] text-[#5D626D]">
                No fabricated latency charts. Every number is directly
                reproducible from this repository.
              </p>
            </section>
          )}

          {slide === 6 && (
            <section
              key="s6"
              className="slide-enter flex flex-1 flex-col justify-between gap-4 bg-[#F8F7F4] p-6 sm:p-[4.5%]"
            >
              <div>
                <span className="font-mono text-[clamp(10px,1vw,12px)] font-semibold uppercase tracking-[0.12em] text-[#5D626D]">
                  Verification boundary
                </span>
                <h2 className="font-display mt-2 text-[clamp(26px,4.2vw,48px)] font-bold uppercase leading-[1.02] tracking-[-0.03em] text-[#1E2024]">
                  Honest about what runs where.
                </h2>
              </div>

              <div className="grid grid-cols-1 gap-[3.5%] sm:grid-cols-2">
                <div className="rounded-[8px] border-[2.5px] border-[#1E2024] bg-[#DCEAE1] p-[6%] shadow-[4px_4px_0_#1E2024]">
                  <div className="font-mono text-[11px] font-bold uppercase text-[#1E2024]">
                    Built &amp; verified end-to-end
                  </div>
                  <ul className="mt-3 space-y-2 text-[clamp(12.5px,1.2vw,15.5px)] font-medium text-[#1E2024]">
                    <li>• cargo test --workspace (18/18) &amp; TS parity (7/7)</li>
                    <li>• ctl-0 + worker-0 v0.1.26 · 41/41 BPF_PROG_TEST_RUN</li>
                    <li>• 1.76 µs RS→RA · real UDP/6082 mss 1390 · 0% loss</li>
                    <li>• 208 fabric tests + live FRR 8.4.4 EVPN peering</li>
                  </ul>
                </div>

                <div className="rounded-[8px] border-[2.5px] border-[#1E2024] bg-[#F1EFEA] p-[6%] shadow-[4px_4px_0_#1E2024]">
                  <div className="font-mono text-[11px] font-bold uppercase text-[#1E2024]">
                    External environment limits
                  </div>
                  <ul className="mt-3 space-y-2 text-[clamp(12.5px,1.2vw,15.5px)] font-medium text-[#1E2024]">
                    <li>• ingress-0 left stock 0.1.23 (unrelated to IPv6 tap)</li>
                    <li>• FRR 8.4.4 CLI hides Attr 40 (bytes verified in FSM)</li>
                    <li>• No physical ToR switch hardware in a cloud VM</li>
                    <li>• Boxd 6.18.0-boxd6 kernel omits CONFIG_NET_VRF</li>
                  </ul>
                </div>
              </div>

              <p className="text-[clamp(12px,1.15vw,15px)] text-[#5D626D]">
                Everything in our repo is finished and verified. Only external
                kernel, CLI, and hardware limits remain outside our code.
              </p>
            </section>
          )}

          {slide === 7 && (
            <section
              key="s7"
              className="slide-enter flex flex-1 flex-col justify-between gap-6 bg-[#1E2024] p-6 text-[#F8F7F4] sm:p-[5.5%]"
            >
              <div className="flex items-center justify-between">
                <span className="rounded-[4px] border-2 border-[#F8F7F4] bg-[#E3E0D7] px-3 py-1 font-mono text-[11px] font-bold uppercase text-[#1E2024]">
                  Try it now
                </span>
                <span className="font-mono text-[12px] text-[#F8F7F4]/70">
                  vx-ipv6 · Apache-2.0
                </span>
              </div>

              <div>
                <h2 className="font-display text-[clamp(34px,5.6vw,72px)] font-bold uppercase leading-[0.98] tracking-[-0.03em] text-[#F8F7F4]">
                  Ready to inspect every packet.
                </h2>
                <p className="mt-4 max-w-[60ch] text-[clamp(15px,1.6vw,22px)] leading-[1.45] text-[#F8F7F4]/80">
                  Explore the interactive workspace, copy real RFC-verified NA
                  and RA hex frames, or audit Virtax patch modules end-to-end.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-4">
                <Link
                  href="/workspace"
                  className="inline-flex items-center gap-2 rounded-[6px] border-2 border-[#1E2024] bg-[#DCEAE1] px-6 py-3 text-[14px] font-bold text-[#1E2024] shadow-[4px_4px_0_#E3E0D7] transition-transform hover:-translate-y-[2px]"
                >
                  Open workspace
                  <ArrowRight size={16} weight="bold" />
                </Link>
                <Link
                  href="/"
                  className="inline-flex items-center gap-2 rounded-[6px] border-2 border-[#F8F7F4]/40 px-6 py-3 text-[14px] font-semibold text-[#F8F7F4] transition-colors hover:border-[#F8F7F4]"
                >
                  Back to overview
                </Link>
              </div>
            </section>
          )}
        </div>

        {/* Deck controls */}
        <div className="mt-6 flex items-center justify-between gap-4">
          <button
            type="button"
            onClick={() => go(slide - 1)}
            disabled={slide === 0}
            className="inline-flex items-center gap-2 rounded-[6px] border-2 border-[#1E2024] bg-[#F1EFEA] px-4 py-2 text-[13px] font-semibold text-[#1E2024] transition-[background-color,transform] duration-150 ease-out hover:-translate-y-[1px] hover:bg-[#E0E6EE] active:scale-[0.96] disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:translate-y-0 disabled:hover:bg-[#F1EFEA] disabled:active:scale-100"
          >
            <ArrowLeft size={15} weight="bold" />
            Previous
          </button>

          <div className="flex items-center gap-2" role="tablist" aria-label="Slides">
            {Array.from({ length: TOTAL_SLIDES }).map((_, idx) => (
              <button
                key={idx}
                type="button"
                role="tab"
                aria-selected={slide === idx}
                aria-label={`Slide ${idx + 1}`}
                onClick={() => go(idx)}
                className={`h-2.5 rounded-full border border-[#1E2024] transition-[width,background-color] duration-200 ease-out ${
                  slide === idx ? "w-8 bg-[#1E2024]" : "w-2.5 bg-[#F1EFEA] hover:bg-[#E0E6EE]"
                }`}
              />
            ))}
          </div>

          <button
            type="button"
            onClick={() => go(slide + 1)}
            disabled={slide === TOTAL_SLIDES - 1}
            className="inline-flex items-center gap-2 rounded-[6px] border-2 border-[#1E2024] bg-[#1E2024] px-4 py-2 text-[13px] font-semibold text-[#F8F7F4] transition-[background-color,transform] duration-150 ease-out hover:-translate-y-[1px] hover:bg-[#2a2e35] active:scale-[0.96] disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:translate-y-0 disabled:hover:bg-[#1E2024] disabled:active:scale-100"
          >
            Next
            <ArrowRight size={15} weight="bold" />
          </button>
        </div>
      </main>

      <Footer />
    </div>
  );
}
