"use client";

import { useState } from "react";
import { Check, Copy } from "@phosphor-icons/react";

export function CopyCodeBlock({ code, label }: { code: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div className="mt-6 overflow-hidden rounded-2xl border border-[#DDD9CF] bg-[#F1EFEA]">
      <div className="flex items-center justify-between gap-3 border-b border-[#DDD9CF] bg-[#ECEAE3] px-5 py-2.5">
        <span className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-[#5D626D]">
          {label ?? "Commands"}
        </span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-[#C9C4B8] bg-[#F8F7F4] px-3 py-1 font-mono text-[11px] text-[#1E2024] transition-[background-color,transform] duration-150 hover:bg-[#E3E0D7] active:scale-[0.96]"
        >
          {copied ? <Check size={12} className="text-[#1F4E37]" /> : <Copy size={12} />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="overflow-x-auto p-5 font-mono text-[12px] leading-[1.85] text-[#1E2024]">
        <code>{code}</code>
      </pre>
    </div>
  );
}
