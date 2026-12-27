import { NextResponse } from "next/server";

export async function GET() {
  const api = process.env.VIRTAX_API?.trim() || null;
  const hasKey = Boolean(process.env.VIRTAX_API_KEY?.trim());
  return NextResponse.json({
    ok: true,
    service: "vx-ipv6-web",
    mode: api && hasKey ? "live-configured" : "local-engine",
    virtaxApiConfigured: Boolean(api),
    mtu: 1450,
    maxRules: 32,
  });
}
