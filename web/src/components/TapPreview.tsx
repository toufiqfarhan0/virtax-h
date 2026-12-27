"use client";

import { useState } from "react";

export function TapPreview() {
  const [mode, setMode] = useState<"before" | "after">("before");
  const isBefore = mode === "before";

  return (
    <div className="overflow-hidden rounded-2xl border border-[#C9C4B8] bg-[#F1EFEA]">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#DDD9CF] bg-[#ECEAE3] px-5 py-3.5">
        <span className="font-mono text-[11px] font-medium uppercase tracking-[0.1em] text-[#5D626D]">
          {isBefore ? "mch_2c79fc0c70916c4d0308 · captured live" : "mch_81ef5be79eeacf3f0dab · live TCX proof"}
        </span>

        <div
          role="tablist"
          aria-label="Compare Virtax tap behavior"
          className="inline-flex rounded-lg border border-[#DDD9CF] bg-[#F8F7F4] p-0.5"
        >
          <button
            type="button"
            role="tab"
            aria-selected={isBefore}
            onClick={() => setMode("before")}
            className={`rounded-md px-3 py-1 font-mono text-[11px] font-medium transition-[background-color,color,transform] duration-150 ease-out active:scale-[0.96] ${
              isBefore
                ? "bg-[#2C3037] text-[#F8F7F4]"
                : "text-[#5D626D] hover:text-[#1E2024]"
            }`}
          >
            Stock 0.1.23
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={!isBefore}
            onClick={() => setMode("after")}
            className={`rounded-md px-3 py-1 font-mono text-[11px] font-medium transition-[background-color,color,transform] duration-150 ease-out active:scale-[0.96] ${
              !isBefore
                ? "bg-[#2C3037] text-[#F8F7F4]"
                : "text-[#5D626D] hover:text-[#1E2024]"
            }`}
          >
            With vx-ipv6
          </button>
        </div>
      </div>

      {/* Minimal animated flow diagram in pure stone shades */}
      <div className="border-b border-[#DDD9CF] px-5 py-6">
        <div className="grid grid-cols-[1fr_auto_1fr] items-center gap-3">
          <div className="rounded-xl border border-[#DDD9CF] bg-[#F8F7F4] px-4 py-3">
            <div className="font-mono text-[10px] uppercase tracking-[0.1em] text-[#7D828D]">
              Guest VM
            </div>
            <div className="mt-1 font-mono text-[13px] font-semibold text-[#1E2024]">
              eth0 · MTU 1450
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#5D626D]">
              IPv6 NS / RS probe
            </div>
          </div>

          <div className="flex flex-col items-center gap-1.5">
            <div className="relative h-[2px] w-14 overflow-hidden rounded-full bg-[#C9C4B8] sm:w-20">
              <span
                className={`signal-runner absolute inset-y-0 left-0 w-7 rounded-full ${
                  isBefore ? "bg-[#6E2828]" : "bg-[#1F4E37]"
                }`}
              />
            </div>
            <span className="font-mono text-[9.5px] uppercase tracking-[0.08em] text-[#5D626D]">
              {isBefore ? "dropped" : "0x86dd"}
            </span>
          </div>

          <div
            className={`rounded-xl border px-4 py-3 transition-colors duration-200 ${
              isBefore
                ? "border-[#D8BDBD] bg-[#F0DFDF]/55"
                : "border-[#B9D0C1] bg-[#DCEAE1]/65"
            }`}
          >
            <div className="font-mono text-[10px] uppercase tracking-[0.1em] text-[#5D626D]">
              Tap eBPF
            </div>
            <div
              className={`mt-1 font-mono text-[13px] font-semibold ${
                isBefore ? "text-[#6E2828]" : "text-[#1F4E37]"
              }`}
            >
              {isBefore ? "NotIpv4 drop" : "7 µs inline RA"}
            </div>
            <div className="mt-0.5 text-[11.5px] text-[#5D626D]">
              {isBefore ? "No IPv6 handler" : "TCX Order::First"}
            </div>
          </div>
        </div>
      </div>

      {/* Exact receipt / target block */}
      <div className="bg-[#F8F7F4] px-5 py-5">
        <pre
          key={mode}
          className="panel-enter overflow-x-auto pb-1 font-mono text-[12px] leading-[1.8] text-[#1E2024]"
        >
          {isBefore ? (
            <code>{`6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc pfifo_fast qlen 1000
    link/ether 02:00:0a:40:00:02 brd ff:ff:ff:ff:ff:ff
    inet 10.64.0.2/32 scope global eth0
       valid_lft forever preferred_lft forever
    inet6 fe80::aff:fe40:2/64 scope link `}
              <span className="font-semibold text-[#6E2828]">tentative</span>
              {`
       valid_lft forever preferred_lft forever`}</code>
          ) : (
            <code>{`6: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450
    inet6 fd1f:b15d:3ec4:4000:0:aff:fe40:2/64 global `}
              <span className="font-semibold text-[#1F4E37]">dynamic</span>
              {`
    inet6 fe80::aff:fe40:2/64 scope link `}
              <span className="font-semibold text-[#1F4E37]">ready</span>
              {`
    default via fe80::1 · RS→RA 7 µs · ping6 0% loss
    GET http://[fd1f:b15d:3ec4:4000::1]:8095/ → 200 OK`}</code>
          )}
        </pre>
      </div>
    </div>
  );
}
