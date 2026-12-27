"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { ArrowRight } from "@phosphor-icons/react";
import {
  buildNeighborAdvertisementHex,
  buildRouterAdvertisementHex,
  clusterPrefixFromSeed,
  deterministicMac,
  formatIpv6,
  GATEWAY_IPV6_STR,
  linkLocalForMac,
  machineAddress,
  networkPrefix,
  parseIpv6,
  planCluster,
} from "@/lib/ipv6";

const PRESETS = ["virtax-prod-eu", "staging-us-east", "edge-ap-south"];

export function LiveSeedBar() {
  const [seed, setSeed] = useState("virtax-prod-eu");
  const cleanSeed = seed.trim() || "virtax-prod-eu";

  const derived = useMemo(() => {
    const plan = planCluster(cleanSeed, 1, 1);
    const cluster = clusterPrefixFromSeed(cleanSeed);
    const net = networkPrefix(cluster, 1);
    const mac = deterministicMac(1, 1);
    const guestLl = linkLocalForMac(mac);
    const guestIp = machineAddress(net, mac);
    const gw = parseIpv6(GATEWAY_IPV6_STR)!;
    const na = buildNeighborAdvertisementHex(gw, guestLl, guestIp);
    const ra = buildRouterAdvertisementHex(gw, guestLl, net, gw);
    const parts = formatIpv6(guestIp).split(":");
    return {
      plan,
      vm: plan.machines[0],
      prefix48: parts.slice(0, 3).join(":"),
      subnet16: parts[3] || "1",
      iid64: parts.slice(4).join(":"),
      naBytes: na.bytes,
      raBytes: ra.bytes,
    };
  }, [cleanSeed]);

  return (
    <div className="grid grid-cols-1 gap-8 lg:grid-cols-[0.9fr_1.1fr] lg:items-center">
      <div>
        <label
          htmlFor="home-seed-input"
          className="font-mono text-[11px] uppercase tracking-[0.12em] text-[#5D626D]"
        >
          Cluster seed (RFC 4193 FNV-1a)
        </label>
        <input
          id="home-seed-input"
          name="home-seed"
          type="text"
          value={seed}
          onChange={(e) => setSeed(e.target.value)}
          className="mt-2.5 w-full rounded-xl border border-[#C9C4B8] bg-[#F8F7F4] px-4 py-3 font-mono text-[15px] text-[#1E2024] outline-none transition-colors duration-150 focus:border-[#2C3037]"
        />

        <div className="mt-3 flex flex-wrap gap-2">
          {PRESETS.map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => setSeed(preset)}
              className={`rounded-lg border px-3 py-1 font-mono text-[11.5px] transition-[background-color,color,border-color,transform] duration-150 active:scale-[0.96] ${
                cleanSeed === preset
                  ? "border-[#2C3037] bg-[#2C3037] text-[#F8F7F4]"
                  : "border-[#DDD9CF] bg-[#F8F7F4] text-[#5D626D] hover:border-[#C9C4B8] hover:text-[#1E2024]"
              }`}
            >
              {preset}
            </button>
          ))}
        </div>

        <p className="mt-5 max-w-[44ch] text-[14.5px] leading-[1.65] text-[#5D626D]">
          Matches Rust core and <code className="font-mono text-[12.5px] text-[#1E2024]">tests/vectors/rfc_vectors.json</code>{" "}
          byte-for-byte — try any cluster name to see its exact 128-bit layout.
        </p>

        <Link
          href="/workspace"
          className="group mt-6 inline-flex items-center gap-2 text-[14px] font-medium text-[#1E2024] underline decoration-[#C9C4B8] underline-offset-4 transition-colors duration-150 hover:decoration-[#1E2024]"
        >
          Open full planner &amp; tracer
          <ArrowRight
            size={15}
            className="transition-transform duration-150 group-hover:translate-x-0.5"
          />
        </Link>
      </div>

      <div className="rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA] p-6 sm:p-7">
        <div className="font-mono text-[10.5px] uppercase tracking-[0.12em] text-[#5D626D]">
          128-bit Address Anatomy · vm-1
        </div>
        <div className="mt-3 flex overflow-hidden rounded-xl border border-[#C9C4B8] font-mono text-[12px] font-semibold text-[#1E2024]">
          <div className="w-[38%] bg-[#ECEAE3] px-3 py-3">
            <div className="text-[10px] font-normal text-[#5D626D]">48-bit ULA</div>
            <div className="truncate">{derived.prefix48}</div>
          </div>
          <div className="w-[16%] border-x border-[#C9C4B8] bg-[#E3E0D7] px-2 py-3 text-center">
            <div className="text-[10px] font-normal text-[#5D626D]">16-bit</div>
            <div className="truncate">:{derived.subnet16}:</div>
          </div>
          <div className="w-[46%] bg-[#D8D4CA] px-3 py-3">
            <div className="text-[10px] font-normal text-[#3E424A]">64-bit EUI-64</div>
            <div className="truncate">{derived.iid64}</div>
          </div>
        </div>

        <dl className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="rounded-xl border border-[#DDD9CF] bg-[#F8F7F4] p-4">
            <dt className="font-mono text-[10px] uppercase tracking-[0.1em] text-[#7D828D]">
              Cluster /48
            </dt>
            <dd className="mt-1 break-all font-mono text-[13px] font-semibold text-[#1E2024]">
              {derived.plan.clusterUla}
            </dd>
          </div>
          <div className="rounded-xl border border-[#DDD9CF] bg-[#F8F7F4] p-4">
            <dt className="font-mono text-[10px] uppercase tracking-[0.1em] text-[#7D828D]">
              Tenant /64
            </dt>
            <dd className="mt-1 break-all font-mono text-[13px] font-semibold text-[#1E2024]">
              {derived.plan.networkPrefix}
            </dd>
          </div>
          <div className="rounded-xl border border-[#DDD9CF] bg-[#F8F7F4] p-4">
            <dt className="font-mono text-[10px] uppercase tracking-[0.1em] text-[#7D828D]">
              vm-1 Link-Local
            </dt>
            <dd className="mt-1 break-all font-mono text-[13px] font-semibold text-[#1E2024]">
              {derived.vm?.linkLocal}
            </dd>
          </div>
          <div className="rounded-xl border border-[#DDD9CF] bg-[#F8F7F4] p-4">
            <dt className="font-mono text-[10px] uppercase tracking-[0.1em] text-[#7D828D]">
              CLI Frames (csum 0x0000)
            </dt>
            <dd className="mt-1 font-mono text-[13px] font-semibold text-[#1E2024]">
              NA {derived.naBytes} B · RA {derived.raBytes} B
            </dd>
          </div>
        </dl>
      </div>
    </div>
  );
}
