import type { Metadata } from "next";
import { Inter, JetBrains_Mono, Space_Grotesk } from "next/font/google";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const spaceGrotesk = Space_Grotesk({
  subsets: ["latin"],
  variable: "--font-space-grotesk",
  weight: ["400", "500", "600", "700"],
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains-mono",
  weight: ["400", "500", "600"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "vx-ipv6 — Dual-Stack IPv6 for Virtax",
  description:
    "RFC 4193 ULA addressing, inline Neighbor Discovery, Geneve-safe MTU 1450, and 128-bit eBPF egress filtering for boxd-sh/virtax.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`${inter.variable} ${spaceGrotesk.variable} ${jetbrainsMono.variable}`}
    >
      <body className="min-h-[100dvh] bg-[#F8F7F4] text-[#1E2024] antialiased selection:bg-[#E3E0D7] selection:text-[#1E2024]">
        {children}
      </body>
    </html>
  );
}
