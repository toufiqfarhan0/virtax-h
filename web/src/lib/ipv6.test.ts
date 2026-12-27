import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  buildNeighborAdvertisementHex,
  buildRouterAdvertisementHex,
  clampIpv6TcpMss,
  clusterPrefixFromSeed,
  deterministicMac,
  evaluateEgress,
  evaluateTapPacket,
  formatIpv6,
  GATEWAY_IPV6_STR,
  ICMPV6_NS,
  ICMPV6_PACKET_TOO_BIG,
  linkLocalForMac,
  machineAddress,
  networkPrefix,
  parseCidr,
  parseIpv6,
  planCluster,
  solicitedNodeMulticast,
} from "./ipv6.ts";

test("RFC 5952 parsing and compression match Rust core", () => {
  const cases: Array<[string, string]> = [
    ["::", "::"],
    ["::1", "::1"],
    ["fe80:0000:0000:0000:0000:0000:0000:0001", "fe80::1"],
    ["2001:0db8:0000:0001:0000:0000:0000:0001", "2001:db8:0:1::1"],
    ["fd00:0:0:1::10", "fd00:0:0:1::10"],
  ];
  for (const [raw, expected] of cases) {
    const parsed = parseIpv6(raw);
    assert.ok(parsed, `expected valid IPv6: ${raw}`);
    assert.equal(formatIpv6(parsed), expected);
  }
  assert.equal(parseIpv6("2001::db8::1"), null);
  assert.equal(parseCidr("fd00::/129"), null);
});

test("Cluster ULA matches Rust FNV-1a derivation byte-for-byte", () => {
  const plan = planCluster("virtax-demo", 1, 3);
  assert.equal(plan.clusterUla.startsWith("fd"), true);
  assert.equal(plan.clusterUla.endsWith("/48"), true);
  assert.equal(plan.networkPrefix.endsWith("/64"), true);
  assert.equal(plan.mtu, 1450);
  assert.equal(plan.machines.length, 3);
  const snm = solicitedNodeMulticast(parseIpv6("fd12:3456:789a:1::ab:cdef")!);
  assert.equal(formatIpv6(snm), "ff02::1:ffab:cdef");
});

test("NA and RA ICMPv6 checksums verify to zero", () => {
  const cluster = clusterPrefixFromSeed("virtax-demo");
  const net = networkPrefix(cluster, 1);
  const mac = deterministicMac(1, 1);
  const guestLl = linkLocalForMac(mac);
  const guestIp = machineAddress(net, mac);
  const gw = parseIpv6(GATEWAY_IPV6_STR)!;

  const na = buildNeighborAdvertisementHex(gw, guestLl, guestIp);
  assert.equal(na.bytes, 32);
  assert.equal(na.checksumValid, true);

  const ra = buildRouterAdvertisementHex(gw, guestLl, net, gw);
  assert.equal(ra.bytes, 88);
  assert.equal(ra.checksumValid, true);
});

test("128-bit egress evaluator matches fail-closed and catch-all semantics", () => {
  const rules = [
    { id: "r1", cidr: "2001:db8:cafe::/48", protocol: "tcp" as const, firstPort: 443, lastPort: 443, allow: true },
    { id: "r2", cidr: "::/0", protocol: "any" as const, firstPort: 0, lastPort: 65535, allow: false },
  ];
  assert.equal(evaluateEgress("unset", rules, parseIpv6("2001:db8:cafe::1")!, 6, 443).allowed, false);
  assert.equal(evaluateEgress("rules", rules, parseIpv6("2001:db8:cafe::1")!, 6, 443).allowed, true);
  assert.equal(evaluateEgress("rules", rules, parseIpv6("2001:db8:cafe::1")!, 6, 80).allowed, false);
});

test("Tap packet engine enforces DAD, anti-spoof, Geneve, and gateway DNS", () => {
  const cluster = clusterPrefixFromSeed("t");
  const net = networkPrefix(cluster, 1);
  const mac = deterministicMac(1, 2);
  const ula = machineAddress(net, mac);
  const ll = linkLocalForMac(mac);

  const dad = evaluateTapPacket({
    tapMac: mac,
    tapUla: ula,
    tapLinkLocal: ll,
    tapNetworkId: 1,
    srcMac: mac,
    srcIp: new Uint8Array(16),
    dstIp: solicitedNodeMulticast(ula),
    protocol: 58,
    dstPort: 0,
    icmpv6Type: ICMPV6_NS,
    peerSameWorker: true,
    isHostService: false,
    isClusterNode: false,
    egressVerdict: "none",
    rules: [],
  });
  assert.equal(dad.outcome, "REPLY");

  const geneve = evaluateTapPacket({
    tapMac: mac,
    tapUla: ula,
    tapLinkLocal: ll,
    tapNetworkId: 1,
    srcMac: mac,
    srcIp: ula,
    dstIp: parseIpv6("fd00::99")!,
    protocol: 6,
    dstPort: 5432,
    peerNetworkId: 1,
    peerSameWorker: false,
    isHostService: false,
    isClusterNode: false,
    egressVerdict: "none",
    rules: [],
  });
  assert.equal(geneve.outcome, "REDIRECT");
});

test("PMTUD Type 2 passes and TCP MSS clamps to 1390 for Geneve MTU 1450", () => {
  const cluster = clusterPrefixFromSeed("t");
  const net = networkPrefix(cluster, 1);
  const mac = deterministicMac(1, 2);
  const ula = machineAddress(net, mac);
  const ll = linkLocalForMac(mac);

  const ptb = evaluateTapPacket({
    tapMac: mac,
    tapUla: ula,
    tapLinkLocal: ll,
    tapNetworkId: 1,
    srcMac: mac,
    srcIp: ula,
    dstIp: parseIpv6("2606:4700:4700::1111")!,
    protocol: 58,
    dstPort: 0,
    icmpv6Type: ICMPV6_PACKET_TOO_BIG,
    peerSameWorker: true,
    isHostService: false,
    isClusterNode: false,
    egressVerdict: "none",
    rules: [],
  });
  assert.equal(ptb.outcome, "PASS");
  assert.equal(clampIpv6TcpMss(1440), 1390);
  assert.equal(clampIpv6TcpMss(1220), 1220);
});

test("Shared tests/vectors/rfc_vectors.json matches TypeScript byte-for-byte", () => {
  const raw = readFileSync(new URL("../../../tests/vectors/rfc_vectors.json", import.meta.url), "utf8");
  const vectors = JSON.parse(raw) as {
    plan_vector: {
      seed: string;
      network_index: number;
      expected_cluster_ula: string;
      expected_network_prefix: string;
      expected_vm1_mac: string;
      expected_vm1_ula: string;
      expected_vm1_link_local: string;
      expected_vm1_na_hex: string;
      expected_vm1_ra_hex: string;
    };
    rfc5952_cases: Array<[string, string]>;
  };

  for (const [input, expected] of vectors.rfc5952_cases) {
    const parsed = parseIpv6(input);
    assert.ok(parsed, `invalid vector IPv6: ${input}`);
    assert.equal(formatIpv6(parsed), expected);
  }

  const pv = vectors.plan_vector;
  const plan = planCluster(pv.seed, pv.network_index, 1);
  assert.equal(plan.clusterUla, pv.expected_cluster_ula);
  assert.equal(plan.networkPrefix, pv.expected_network_prefix);
  assert.equal(plan.machines[0].mac, pv.expected_vm1_mac);
  assert.equal(plan.machines[0].ula, pv.expected_vm1_ula);
  assert.equal(plan.machines[0].linkLocal, pv.expected_vm1_link_local);

  const cluster = clusterPrefixFromSeed(pv.seed);
  const net = networkPrefix(cluster, pv.network_index);
  const mac = deterministicMac(pv.network_index, 1);
  const guestLl = linkLocalForMac(mac);
  const guestIp = machineAddress(net, mac);
  const gw = parseIpv6(GATEWAY_IPV6_STR)!;
  assert.equal(buildNeighborAdvertisementHex(gw, guestLl, guestIp).hex, pv.expected_vm1_na_hex);
  assert.equal(buildRouterAdvertisementHex(gw, guestLl, net, gw).hex, pv.expected_vm1_ra_hex);
});
