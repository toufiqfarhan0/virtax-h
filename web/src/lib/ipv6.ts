/**
 * Pure TypeScript mirror of `crates/vx-ipv6-core` (`addr.rs`, `ndp.rs`, `egress.rs`, `packet.rs`).
 * Zero dependencies. Tested directly against the same RFC 4193, 4291, 4443, 4861, and 5952 vectors.
 */

export const VIRTAX_IPV6_MTU = 1450;
export const MAX_RULES = 32;
export const GATEWAY_IPV6_STR = "fe80::1";
export const GATEWAY_MAC = [0x02, 0x76, 0x00, 0x00, 0x00, 0x01] as const;

export const ICMPV6_PACKET_TOO_BIG = 2;
export const ICMPV6_RS = 133;
export const ICMPV6_RA = 134;
export const ICMPV6_NS = 135;
export const ICMPV6_NA = 136;
export const IPV6_TCP_MSS_CLAMP = VIRTAX_IPV6_MTU - 40 - 20;

export function clampIpv6TcpMss(offered: number): number {
  return offered > IPV6_TCP_MSS_CLAMP ? IPV6_TCP_MSS_CLAMP : offered;
}

export type Ipv6Bytes = Uint8Array; // always 16 bytes
export type MacBytes = readonly [number, number, number, number, number, number];

export interface Ipv6Block {
  address: Ipv6Bytes;
  mask: Ipv6Bytes;
  prefixLen: number;
  cidr: string;
}

export interface PlannedMachine {
  id: string;
  name: string;
  mac: string;
  ula: string;
  linkLocal: string;
  solicitedNode: string;
  solicitedMac: string;
}

export interface ClusterPlan {
  seed: string;
  clusterUla: string;
  networkIndex: number;
  networkPrefix: string;
  gateway: string;
  mtu: number;
  machines: PlannedMachine[];
}

export type ProtocolName = "any" | "tcp" | "udp" | "icmpv6";

export interface EgressRule {
  id: string;
  cidr: string;
  protocol: ProtocolName;
  firstPort: number;
  lastPort: number;
  allow: boolean;
}

export interface TraceStep {
  stage: string;
  result: "PASS" | "REPLY" | "REDIRECT" | "SKIP" | "DROP";
  detail: string;
}

export interface PacketEvaluation {
  outcome: "PASS" | "REPLY" | "REDIRECT" | "DROP";
  summary: string;
  steps: TraceStep[];
}

export interface PacketScenarioInput {
  tapMac: MacBytes;
  tapUla: Ipv6Bytes;
  tapLinkLocal: Ipv6Bytes;
  tapNetworkId: number;
  srcMac: MacBytes;
  srcIp: Ipv6Bytes;
  dstIp: Ipv6Bytes;
  protocol: number; // 6=tcp, 17=udp, 58=icmpv6
  dstPort: number;
  icmpv6Type?: number;
  peerNetworkId?: number;
  peerSameWorker: boolean;
  isHostService: boolean;
  isClusterNode: boolean;
  egressVerdict: "unset" | "everything" | "rules" | "none";
  rules: EgressRule[];
}

function protocolNumber(p: ProtocolName): number {
  if (p === "tcp") return 6;
  if (p === "udp") return 17;
  if (p === "icmpv6") return 58;
  return 0;
}

function parseGroups(part: string): number[] | null {
  if (part.length === 0) return [];
  const items = part.split(":");
  const out: number[] = [];
  for (const item of items) {
    if (item.length === 0 || item.length > 4 || !/^[0-9a-fA-F]+$/.test(item)) {
      return null;
    }
    out.push(Number.parseInt(item, 16));
  }
  return out;
}

export function parseIpv6(input: string): Ipv6Bytes | null {
  const s = input.trim();
  if (!s) return null;
  const parts = s.split("::");
  if (parts.length > 2) return null;

  const head = parseGroups(parts[0]);
  if (!head) return null;
  const groups = new Array<number>(8).fill(0);

  if (parts.length === 2) {
    const tail = parseGroups(parts[1]);
    if (!tail || head.length + tail.length >= 8) return null;
    head.forEach((g, i) => {
      groups[i] = g;
    });
    const start = 8 - tail.length;
    tail.forEach((g, i) => {
      groups[start + i] = g;
    });
  } else {
    if (head.length !== 8) return null;
    head.forEach((g, i) => {
      groups[i] = g;
    });
  }

  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    out[i * 2] = (groups[i] >> 8) & 0xff;
    out[i * 2 + 1] = groups[i] & 0xff;
  }
  return out;
}

export function formatIpv6(addr: Ipv6Bytes): string {
  const groups: number[] = [];
  for (let i = 0; i < 8; i++) {
    groups.push((addr[i * 2] << 8) | addr[i * 2 + 1]);
  }
  let bestStart = 0;
  let bestLen = 0;
  let curStart = 0;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curLen === 0) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestLen = curLen;
        bestStart = curStart;
      }
    } else {
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
  return `${left}::${right}`;
}

export function prefixMask(prefixLen: number): Ipv6Bytes {
  const mask = new Uint8Array(16);
  const full = Math.floor(prefixLen / 8);
  const rem = prefixLen % 8;
  for (let i = 0; i < Math.min(full, 16); i++) {
    mask[i] = 0xff;
  }
  if (full < 16 && rem > 0) {
    mask[full] = (0xff << (8 - rem)) & 0xff;
  }
  return mask;
}

export function applyMask(addr: Ipv6Bytes, mask: Ipv6Bytes): Ipv6Bytes {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = addr[i] & mask[i];
  }
  return out;
}

export function bytesEqual(a: Uint8Array | readonly number[], b: Uint8Array | readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function parseCidr(input: string): Ipv6Block | null {
  const idx = input.trim().indexOf("/");
  if (idx <= 0) return null;
  const addrStr = input.trim().slice(0, idx);
  const lenStr = input.trim().slice(idx + 1);
  if (!/^\d+$/.test(lenStr)) return null;
  const prefixLen = Number.parseInt(lenStr, 10);
  if (prefixLen < 0 || prefixLen > 128) return null;
  const parsed = parseIpv6(addrStr);
  if (!parsed) return null;
  const mask = prefixMask(prefixLen);
  const address = applyMask(parsed, mask);
  return {
    address,
    mask,
    prefixLen,
    cidr: `${formatIpv6(address)}/${prefixLen}`,
  };
}

export function blockContains(block: Ipv6Block, addr: Ipv6Bytes): boolean {
  return bytesEqual(applyMask(addr, block.mask), block.address);
}

export function isUnspecified(addr: Ipv6Bytes): boolean {
  return addr.every((b) => b === 0);
}

export function isMulticast(addr: Ipv6Bytes): boolean {
  return addr[0] === 0xff;
}

export function isLinkLocal(addr: Ipv6Bytes): boolean {
  return addr[0] === 0xfe && (addr[1] & 0xc0) === 0x80;
}

/** FNV-1a 64-bit matching `crates/vx-ipv6-core/src/addr.rs`. */
export function clusterPrefixFromSeed(seed: string): Ipv6Block {
  let hash = 0xcbf29ce484222325n;
  const prime = 0x0100000001b3n;
  const mask64 = 0xffffffffffffffffn;
  const encoder = new TextEncoder();
  for (const byte of encoder.encode(seed)) {
    hash ^= BigInt(byte);
    hash = (hash * prime) & mask64;
  }
  const addr = new Uint8Array(16);
  addr[0] = 0xfd;
  for (let i = 0; i < 5; i++) {
    addr[1 + i] = Number((hash >> BigInt((7 - i) * 8)) & 0xffn);
  }
  const mask = prefixMask(48);
  const masked = applyMask(addr, mask);
  return {
    address: masked,
    mask,
    prefixLen: 48,
    cidr: `${formatIpv6(masked)}/48`,
  };
}

export function networkPrefix(cluster: Ipv6Block, networkIndex: number): Ipv6Block {
  const addr = new Uint8Array(cluster.address);
  addr[6] = (networkIndex >> 8) & 0xff;
  addr[7] = networkIndex & 0xff;
  const mask = prefixMask(64);
  const masked = applyMask(addr, mask);
  return {
    address: masked,
    mask,
    prefixLen: 64,
    cidr: `${formatIpv6(masked)}/64`,
  };
}

export function deterministicMac(networkIndex: number, machineIndex: number): MacBytes {
  const n0 = (networkIndex >> 8) & 0xff;
  const n1 = networkIndex & 0xff;
  const m0 = (machineIndex >> 24) & 0xff;
  const m1 = (machineIndex >> 16) & 0xff;
  const m2 = (machineIndex >> 8) & 0xff;
  const m3 = machineIndex & 0xff;
  return [0x02, 0x76, n0 ^ m0, n1 ^ m1, m2, m3] as const;
}

export function eui64InterfaceId(mac: MacBytes): Uint8Array {
  return new Uint8Array([mac[0] ^ 0x02, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]]);
}

export function formatMac(mac: MacBytes): string {
  return mac.map((b) => b.toString(16).padStart(2, "0")).join(":");
}

export function linkLocalForMac(mac: MacBytes): Ipv6Bytes {
  const out = new Uint8Array(16);
  out[0] = 0xfe;
  out[1] = 0x80;
  out.set(eui64InterfaceId(mac), 8);
  return out;
}

export function machineAddress(network: Ipv6Block, mac: MacBytes): Ipv6Bytes {
  const out = new Uint8Array(network.address);
  out.set(eui64InterfaceId(mac), 8);
  return out;
}

export function solicitedNodeMulticast(target: Ipv6Bytes): Ipv6Bytes {
  return new Uint8Array([
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff, target[13], target[14], target[15],
  ]);
}

export function solicitedNodeMac(mcast: Ipv6Bytes): MacBytes {
  return [0x33, 0x33, mcast[12], mcast[13], mcast[14], mcast[15]] as const;
}

export function planCluster(seed: string, networkIndex: number, count: number): ClusterPlan {
  const safeCount = Math.max(1, Math.min(24, count));
  const safeNet = Math.max(0, Math.min(65535, networkIndex));
  const cluster = clusterPrefixFromSeed(seed || "virtax-prod-eu");
  const net = networkPrefix(cluster, safeNet);
  const machines: PlannedMachine[] = [];
  for (let i = 1; i <= safeCount; i++) {
    const mac = deterministicMac(safeNet, i);
    const ula = machineAddress(net, mac);
    const ll = linkLocalForMac(mac);
    const snm = solicitedNodeMulticast(ula);
    machines.push({
      id: `mch_${String(i).padStart(2, "0")}`,
      name: `vm-${String(i).padStart(2, "0")}`,
      mac: formatMac(mac),
      ula: `${formatIpv6(ula)}/128`,
      linkLocal: `${formatIpv6(ll)}/128`,
      solicitedNode: formatIpv6(snm),
      solicitedMac: formatMac(solicitedNodeMac(snm)),
    });
  }
  return {
    seed: seed || "virtax-prod-eu",
    clusterUla: cluster.cidr,
    networkIndex: safeNet,
    networkPrefix: net.cidr,
    gateway: GATEWAY_IPV6_STR,
    mtu: VIRTAX_IPV6_MTU,
    machines,
  };
}

export function icmpv6Checksum(src: Ipv6Bytes, dst: Ipv6Bytes, payload: Uint8Array): number {
  let sum = 0;
  for (let i = 0; i < 16; i += 2) sum += (src[i] << 8) | src[i + 1];
  for (let i = 0; i < 16; i += 2) sum += (dst[i] << 8) | dst[i + 1];
  const len = payload.length;
  sum += (len >>> 16) & 0xffff;
  sum += len & 0xffff;
  sum += 58; // Next Header ICMPv6
  let i = 0;
  while (i + 1 < len) {
    sum += (payload[i] << 8) | payload[i + 1];
    i += 2;
  }
  if (i < len) sum += payload[i] << 8;
  while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return (~sum) & 0xffff;
}

export function buildNeighborAdvertisementHex(
  srcGateway: Ipv6Bytes,
  dstGuest: Ipv6Bytes,
  target: Ipv6Bytes,
  gatewayMac: MacBytes = GATEWAY_MAC,
): { hex: string; bytes: number; checksumValid: boolean } {
  const buf = new Uint8Array(32);
  buf[0] = ICMPV6_NA;
  buf[1] = 0;
  buf[4] = 0xe0; // R=1, S=1, O=1
  buf.set(target, 8);
  buf[24] = 2; // Target Link-Layer Address option
  buf[25] = 1;
  buf.set(gatewayMac, 26);
  const csum = icmpv6Checksum(srcGateway, dstGuest, buf);
  buf[2] = (csum >> 8) & 0xff;
  buf[3] = csum & 0xff;
  const verified = icmpv6Checksum(srcGateway, dstGuest, buf) === 0;
  return {
    hex: Array.from(buf).map((b) => b.toString(16).padStart(2, "0")).join(""),
    bytes: buf.length,
    checksumValid: verified,
  };
}

export function buildRouterAdvertisementHex(
  srcGateway: Ipv6Bytes,
  dstGuest: Ipv6Bytes,
  prefix: Ipv6Block,
  dnsServer: Ipv6Bytes,
  gatewayMac: MacBytes = GATEWAY_MAC,
): { hex: string; bytes: number; checksumValid: boolean } {
  const buf = new Uint8Array(88);
  buf[0] = ICMPV6_RA;
  buf[4] = 64; // Hop limit
  buf[6] = (1800 >> 8) & 0xff;
  buf[7] = 1800 & 0xff;

  // Option 1: Source Link-Layer Address
  buf[16] = 1;
  buf[17] = 1;
  buf.set(gatewayMac, 18);

  // Option 5: MTU (1450)
  buf[24] = 5;
  buf[25] = 1;
  buf[30] = (VIRTAX_IPV6_MTU >> 8) & 0xff;
  buf[31] = VIRTAX_IPV6_MTU & 0xff;

  // Option 3: Prefix Information (A=1, L=0)
  buf[32] = 3;
  buf[33] = 4;
  buf[34] = prefix.prefixLen;
  buf[35] = 0x40;
  buf[36] = 0x00; buf[37] = 0x01; buf[38] = 0x51; buf[39] = 0x80; // 86400s
  buf[40] = 0x00; buf[41] = 0x00; buf[42] = 0x38; buf[43] = 0x40; // 14400s
  buf.set(prefix.address, 48);

  // Option 25: RDNSS
  buf[64] = 25;
  buf[65] = 3;
  buf[70] = 0x07; buf[71] = 0x08; // 1800s
  buf.set(dnsServer, 72);

  const csum = icmpv6Checksum(srcGateway, dstGuest, buf);
  buf[2] = (csum >> 8) & 0xff;
  buf[3] = csum & 0xff;
  const verified = icmpv6Checksum(srcGateway, dstGuest, buf) === 0;
  return {
    hex: Array.from(buf).map((b) => b.toString(16).padStart(2, "0")).join(""),
    bytes: buf.length,
    checksumValid: verified,
  };
}

export function evaluateEgress(
  verdict: "unset" | "everything" | "rules" | "none",
  rules: EgressRule[],
  dst: Ipv6Bytes,
  protocol: number,
  port: number,
): { allowed: boolean; matchedRuleId: string | null; reason: string } {
  if (verdict === "unset" || verdict === "none") {
    return { allowed: false, matchedRuleId: null, reason: `Verdict '${verdict}' fails closed.` };
  }
  if (verdict === "everything") {
    return { allowed: true, matchedRuleId: null, reason: "Verdict 'everything' allows all outbound IPv6." };
  }
  const active = rules.slice(0, MAX_RULES);
  for (const rule of active) {
    const block = parseCidr(rule.cidr);
    if (!block) continue;
    const protoNum = protocolNumber(rule.protocol);
    const protoOk = protoNum === 0 || protoNum === protocol;
    const portOk =
      (rule.firstPort === 0 && rule.lastPort === 65535) ||
      (port >= rule.firstPort && port <= rule.lastPort);
    if (blockContains(block, dst) && protoOk && portOk) {
      return {
        allowed: rule.allow,
        matchedRuleId: rule.id,
        reason: `Matched ${rule.allow ? "ALLOW" : "DENY"} ${block.cidr} (${rule.protocol} ${rule.firstPort}-${rule.lastPort})`,
      };
    }
  }
  return {
    allowed: true,
    matchedRuleId: null,
    reason: "No rule matched within MAX_RULES=32; Virtax first-match falls through to allow (add deny ::/0 catch-all).",
  };
}

export function evaluateTapPacket(input: PacketScenarioInput): PacketEvaluation {
  const gateway = parseIpv6(GATEWAY_IPV6_STR)!;
  const steps: TraceStep[] = [];

  const isDadProbe =
    isUnspecified(input.srcIp) &&
    input.protocol === 58 &&
    (input.icmpv6Type === ICMPV6_NS || input.icmpv6Type === ICMPV6_RS);
  const macOk = bytesEqual(input.srcMac, input.tapMac);
  const ipOk =
    bytesEqual(input.srcIp, input.tapUla) ||
    bytesEqual(input.srcIp, input.tapLinkLocal) ||
    isDadProbe;

  if (!macOk || !ipOk) {
    steps.push({
      stage: "anti-spoof",
      result: "DROP",
      detail: "Source MAC or IPv6 address does not match tap map entry.",
    });
    return { outcome: "DROP", summary: "Dropped: spoofed source identity", steps };
  }
  steps.push({
    stage: "anti-spoof",
    result: "PASS",
    detail: isDadProbe
      ? "Permitted :: source strictly for RFC 4862 DAD/RS."
      : "Source MAC and IPv6 match assigned tap identity.",
  });

  if (input.protocol === 58 && input.icmpv6Type === ICMPV6_NS) {
    steps.push({
      stage: "ndp-responder",
      result: "REPLY",
      detail: "Synthesized 32-byte Neighbor Advertisement (R=1, S=1, O=1) with gateway MAC.",
    });
    return { outcome: "REPLY", summary: "Replied inline with ICMPv6 NA", steps };
  }
  if (input.protocol === 58 && input.icmpv6Type === ICMPV6_RS) {
    steps.push({
      stage: "ndp-responder",
      result: "REPLY",
      detail: "Synthesized 88-byte Router Advertisement (/64 SLAAC, A=1, L=0, MTU 1450, RDNSS fe80::1).",
    });
    return { outcome: "REPLY", summary: "Replied inline with ICMPv6 RA", steps };
  }
  if (input.protocol === 58 && input.icmpv6Type === ICMPV6_PACKET_TOO_BIG) {
    steps.push({
      stage: "pmtud-guard",
      result: "PASS",
      detail: "Allowed ICMPv6 Type 2 (Packet Too Big) per RFC 4890/8200.",
    });
    return { outcome: "PASS", summary: "Passed ICMPv6 Packet Too Big (PMTUD)", steps };
  }
  steps.push({ stage: "ndp-responder", result: "SKIP", detail: "Not an NS/RS control frame." });

  if (isMulticast(input.dstIp)) {
    steps.push({
      stage: "multicast-guard",
      result: "DROP",
      detail: "General multicast (ff00::/8) blocked on Virtax tap.",
    });
    return { outcome: "DROP", summary: "Dropped: multicast blocked", steps };
  }
  steps.push({ stage: "multicast-guard", result: "PASS", detail: "Unicast destination." });

  if (bytesEqual(input.dstIp, gateway)) {
    if ((input.protocol === 17 || input.protocol === 6) && input.dstPort === 53) {
      steps.push({
        stage: "gateway",
        result: "PASS",
        detail: "Allowed DNS query (port 53) to gateway fe80::1.",
      });
      return { outcome: "PASS", summary: "Passed to gateway DNS (fe80::1:53)", steps };
    }
    steps.push({
      stage: "gateway",
      result: "DROP",
      detail: `Blocked non-DNS port ${input.dstPort} on gateway fe80::1.`,
    });
    return { outcome: "DROP", summary: "Dropped: gateway allows DNS port 53 only", steps };
  }

  if (input.peerNetworkId !== undefined) {
    if (input.peerNetworkId !== input.tapNetworkId) {
      steps.push({
        stage: "network-isolation",
        result: "DROP",
        detail: `Cross-network flow blocked (net ${input.tapNetworkId} -> net ${input.peerNetworkId}).`,
      });
      return { outcome: "DROP", summary: "Dropped: isolated across networks", steps };
    }
    if (input.peerSameWorker) {
      steps.push({
        stage: "peer-route",
        result: "REDIRECT",
        detail: "Redirected straight to peer tap on same worker (no bridge).",
      });
      return { outcome: "REDIRECT", summary: "Redirected to local peer tap", steps };
    }
    steps.push({
      stage: "peer-route",
      result: "REDIRECT",
      detail: "Encapsulated in Geneve UDP/6082 to peer worker (MTU 1450).",
    });
    return { outcome: "REDIRECT", summary: "Redirected via Geneve UDP/6082", steps };
  }

  if (input.isHostService) {
    steps.push({
      stage: "host-service",
      result: "PASS",
      detail: "Allowed to registered host service address on any port.",
    });
    return { outcome: "PASS", summary: "Passed to host service", steps };
  }

  if (input.isClusterNode || isLinkLocal(input.dstIp)) {
    steps.push({
      stage: "node-guard",
      result: "DROP",
      detail: input.isClusterNode
        ? "Machine-initiated connection to cluster host blocked."
        : "Unregistered link-local destination blocked.",
    });
    return { outcome: "DROP", summary: "Dropped by node guard", steps };
  }

  const eg = evaluateEgress(input.egressVerdict, input.rules, input.dstIp, input.protocol, input.dstPort);
  steps.push({
    stage: "egress-v6",
    result: eg.allowed ? "PASS" : "DROP",
    detail: eg.reason,
  });
  return {
    outcome: eg.allowed ? "PASS" : "DROP",
    summary: eg.allowed ? "Passed 128-bit egress policy" : "Dropped by 128-bit egress policy",
    steps,
  };
}
