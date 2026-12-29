"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const NAV_ITEMS = [
  { href: "/architecture", label: "Architecture" },
  { href: "/proofs", label: "Proofs" },
  { href: "/workspace", label: "Workspace" },
  { href: "/pitch", label: "Pitch" },
];

export function Header() {
  const pathname = usePathname();

  return (
    <header className="sticky top-0 z-40 border-b border-[#DDD9CF] bg-[#F8F7F4]/92 backdrop-blur-md">
      <div className="mx-auto flex h-16 w-full max-w-[1280px] items-center justify-between px-6 lg:px-10">
        {/* Pure typographic wordmark — no logo, no icon, no favicon */}
        <Link
          href="/"
          className="font-display text-[17.5px] font-bold tracking-[-0.035em] text-[#1E2024] transition-opacity duration-150 hover:opacity-70"
        >
          vx-ipv6
        </Link>

        <nav className="flex items-center gap-7" aria-label="Primary">
          {NAV_ITEMS.map((item) => {
            const active =
              item.href === "/"
                ? pathname === "/"
                : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`relative py-1 text-[14px] font-medium transition-colors duration-150 ${
                  active
                    ? "text-[#1E2024]"
                    : "text-[#5D626D] hover:text-[#1E2024]"
                }`}
              >
                {item.label}
                <span
                  className={`absolute inset-x-0 -bottom-[2px] h-[1.5px] origin-left bg-[#1E2024] transition-transform duration-200 ease-out ${
                    active ? "scale-x-100" : "scale-x-0"
                  }`}
                />
              </Link>
            );
          })}
          <a
            href="https://github.com/boxd-sh/virtax"
            target="_blank"
            rel="noreferrer"
            className="hidden text-[14px] font-medium text-[#5D626D] transition-colors duration-150 hover:text-[#1E2024] sm:inline"
          >
            Virtax
          </a>
        </nav>
      </div>
    </header>
  );
}
