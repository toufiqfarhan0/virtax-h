import Link from "next/link";

export function Footer() {
  return (
    <footer className="border-t border-[#DDD9CF] bg-[#F1EFEA]">
      <div className="mx-auto flex w-full max-w-[1280px] flex-col items-start justify-between gap-4 px-6 py-8 text-[13px] text-[#5D626D] sm:flex-row sm:items-center lg:px-10">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <span className="font-display font-semibold text-[#1E2024]">
            vx-ipv6
          </span>
          <span>Dual-stack IPv6 for boxd-sh/virtax</span>
          <span className="font-mono text-[12px] text-[#7D828D]">
            RFC 4193 · 4291 · 4443 · 4861 · 8200
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-6">
          <Link href="/architecture" className="transition-colors duration-150 hover:text-[#1E2024]">
            Architecture
          </Link>
          <Link href="/proofs" className="transition-colors duration-150 hover:text-[#1E2024]">
            Proofs
          </Link>
          <Link href="/workspace" className="transition-colors duration-150 hover:text-[#1E2024]">
            Workspace
          </Link>
          <Link href="/pitch" className="transition-colors duration-150 hover:text-[#1E2024]">
            Pitch
          </Link>
          <Link href="/api/health" className="font-mono text-[12px] transition-colors duration-150 hover:text-[#1E2024]">
            Health
          </Link>
        </div>
      </div>
    </footer>
  );
}
