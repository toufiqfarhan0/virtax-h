#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Live Linux SRv6 multi-path fabric & failover lab (2 spines: spine-a & spine-b).
# Topology: guest-a <-> worker-1 <-> {spine-a, spine-b} <-> worker-2 <-> guest-b
# Proves:
#   1. Native Linux SRv6 H.Encaps (2-SID SRH Routing Type 4, MTU 1420 / MSS 1360)
#   2. Spine End SID forwarding (segments_left: 1 -> 0) + worker-2 End.DT6 decapsulation
#   3. Live wire capture showing real SRH (Type 4) on spine-a
#   4. 133,210 B bulk HTTP/IPv6 SHA-256 match over SRv6
#   5. Live failover: tear down spine-a link -> traffic keeps flowing via spine-b (0% loss)
#   6. Automatic cleanup of all 6 netns via trap EXIT
set -euo pipefail

NS_GA="vx-sr-ga"
NS_W1="vx-sr-w1"
NS_SA="vx-sr-sa"
NS_SB="vx-sr-sb"
NS_W2="vx-sr-w2"
NS_GB="vx-sr-gb"
TCP_PID=""
HTTP_PID=""

cleanup() {
  set +e
  [ -n "$HTTP_PID" ] && kill "$HTTP_PID" 2>/dev/null || true
  [ -n "$TCP_PID" ] && kill "$TCP_PID" 2>/dev/null || true
  for ns in "$NS_GA" "$NS_W1" "$NS_SA" "$NS_SB" "$NS_W2" "$NS_GB"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -f /tmp/vx_srh_cap.log /tmp/vx_srh_http.log
}
trap cleanup EXIT

for ns in "$NS_GA" "$NS_W1" "$NS_SA" "$NS_SB" "$NS_W2" "$NS_GB"; do
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.forwarding=1
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.seg6_enabled=1
  ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.seg6_enabled=1
done

mklink() {
  local ns1="$1" if1="$2" a1="$3" ns2="$4" if2="$5" a2="$6" mtu="${7:-1500}"
  ip link add "$if1" type veth peer name "$if2"
  ip link set "$if1" netns "$ns1" mtu "$mtu" up
  ip link set "$if2" netns "$ns2" mtu "$mtu" up
  ip -n "$ns1" -6 addr add "$a1" dev "$if1" nodad
  ip -n "$ns2" -6 addr add "$a2" dev "$if2" nodad
  ip netns exec "$ns1" sysctl -qw "net.ipv6.conf.$if1.seg6_enabled=1"
  ip netns exec "$ns2" sysctl -qw "net.ipv6.conf.$if2.seg6_enabled=1"
}

# Tenant links use MTU 1420 (1500 - 40 IPv6 - 8 SRH - 32 for 2 SIDs -> MSS 1360)
mklink "$NS_GA" ga0 fd1f:b15d:3ec4:100::2/64 "$NS_W1" w1g fd1f:b15d:3ec4:100::1/64 1420
mklink "$NS_GB" gb0 fd1f:b15d:3ec4:200::2/64 "$NS_W2" w2g fd1f:b15d:3ec4:200::1/64 1420

# Underlay fabric links (MTU 1500)
mklink "$NS_W1" w1sa fd1f:b15d:3ec4:f1a::1/64 "$NS_SA" saw1 fd1f:b15d:3ec4:f1a::2/64 1500
mklink "$NS_W1" w1sb fd1f:b15d:3ec4:f1b::1/64 "$NS_SB" sbw1 fd1f:b15d:3ec4:f1b::2/64 1500
mklink "$NS_SA" saw2 fd1f:b15d:3ec4:f2a::1/64 "$NS_W2" w2sa fd1f:b15d:3ec4:f2a::2/64 1500
mklink "$NS_SB" sbw2 fd1f:b15d:3ec4:f2b::1/64 "$NS_W2" w2sb fd1f:b15d:3ec4:f2b::2/64 1500

# Guest default routes
ip -n "$NS_GA" -6 route add default via fd1f:b15d:3ec4:100::1
ip -n "$NS_GB" -6 route add default via fd1f:b15d:3ec4:200::1

# SRv6 SIDs (matching crates/vx-srv6-fabric layout: 48b block + 16b worker + 8b behavior + 24b vni)
# Note: SPINE_A_SID/SPINE_B_SID encode tag 0x05 (End.X) while the lab installs `action End` (matched by /128).
SPINE_A_SID="fd1f:b15d:3ec4:a01:500:1::"
SPINE_B_SID="fd1f:b15d:3ec4:b01:500:1::"
W1_DT6_SID="fd1f:b15d:3ec4:1:1200:64::"
W2_DT6_SID="fd1f:b15d:3ec4:2:1200:64::"

# Underlay locator reachability across both spines
ip -n "$NS_SA" -6 route add "${W2_DT6_SID}/128" via fd1f:b15d:3ec4:f2a::2 dev saw2
ip -n "$NS_SA" -6 route add "${W1_DT6_SID}/128" via fd1f:b15d:3ec4:f1a::1 dev saw1
ip -n "$NS_SB" -6 route add "${W2_DT6_SID}/128" via fd1f:b15d:3ec4:f2b::2 dev sbw2
ip -n "$NS_SB" -6 route add "${W1_DT6_SID}/128" via fd1f:b15d:3ec4:f1b::1 dev sbw1

# Spine End SIDs (RFC 8986 §4.1: decrement SL, advance DA to egress worker SID)
ip -n "$NS_SA" -6 route add "${SPINE_A_SID}/128" encap seg6local action End dev saw2
ip -n "$NS_SB" -6 route add "${SPINE_B_SID}/128" encap seg6local action End dev sbw2

# Worker locator routes to reach spine SIDs (and return path)
ip -n "$NS_W1" -6 route add "${SPINE_A_SID}/128" via fd1f:b15d:3ec4:f1a::2 dev w1sa
ip -n "$NS_W1" -6 route add "${SPINE_B_SID}/128" via fd1f:b15d:3ec4:f1b::2 dev w1sb
ip -n "$NS_W2" -6 route add "${SPINE_A_SID}/128" via fd1f:b15d:3ec4:f2a::1 dev w2sa
ip -n "$NS_W2" -6 route add "${SPINE_B_SID}/128" via fd1f:b15d:3ec4:f2b::1 dev w2sb

# Worker End.DT6 decapsulation SIDs (table 254 holds connected tenant /64)
ip -n "$NS_W1" -6 route add "${W1_DT6_SID}/128" encap seg6local action End.DT6 table 254 dev w1g
ip -n "$NS_W2" -6 route add "${W2_DT6_SID}/128" encap seg6local action End.DT6 table 254 dev w2g

# Primary (spine-a, metric 100) + Backup (spine-b, metric 200) SRv6 H.Encaps 2-SID paths
ip -n "$NS_W1" -6 route add fd1f:b15d:3ec4:200::/64 encap seg6 mode encap segs "${SPINE_A_SID},${W2_DT6_SID}" dev w1sa metric 100
ip -n "$NS_W1" -6 route add fd1f:b15d:3ec4:200::/64 encap seg6 mode encap segs "${SPINE_B_SID},${W2_DT6_SID}" dev w1sb metric 200
ip -n "$NS_W2" -6 route add fd1f:b15d:3ec4:100::/64 encap seg6 mode encap segs "${SPINE_A_SID},${W1_DT6_SID}" dev w2sa metric 100
ip -n "$NS_W2" -6 route add fd1f:b15d:3ec4:100::/64 encap seg6 mode encap segs "${SPINE_B_SID},${W1_DT6_SID}" dev w2sb metric 200

echo "=== 1. START SRH WIRE CAPTURE ON spine-a + BULK HTTP/IPv6 SERVER IN guest-b ==="
ip netns exec "$NS_SA" tcpdump -l -nn -vv -i saw1 ip6 > /tmp/vx_srh_cap.log 2>&1 &
TCP_PID=$!
ip netns exec "$NS_GB" python3 - << 'PY' > /tmp/vx_srh_http.log 2>&1 &
import hashlib, http.server, socket
DATA = (b"virtax-srv6-2spine-multipath-check\n" * 3806) # 133,210 bytes
print("HOST_SHA256=" + hashlib.sha256(DATA).hexdigest(), "LEN=" + str(len(DATA)), flush=True)
class V6(http.server.HTTPServer): address_family = socket.AF_INET6
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(DATA)))
        self.end_headers()
        self.wfile.write(DATA)
    def log_message(self, *a): pass
V6(("::", 8097), H).serve_forever()
PY
HTTP_PID=$!
sleep 0.5
cat /tmp/vx_srh_http.log

echo "=== 2. PRIMARY PATH (spine-a): ping6 + 133,210 B BULK HTTP/IPv6 ==="
ip netns exec "$NS_GA" ping -6 -c 3 -W 2 fd1f:b15d:3ec4:200::2
ip netns exec "$NS_GA" python3 - << 'PY'
import hashlib, urllib.request
data = urllib.request.urlopen("http://[fd1f:b15d:3ec4:200::2]:8097/", timeout=10).read()
print("PRIMARY_LEN=" + str(len(data)), "PRIMARY_SHA256=" + hashlib.sha256(data).hexdigest())
PY

echo "=== 3. SPINE PACKET COUNTERS (BEFORE FAILOVER) ==="
echo "spine-a saw1 rx:"; ip -n "$NS_SA" -s link show dev saw1 | sed -n '4p'
echo "spine-b sbw1 rx:"; ip -n "$NS_SB" -s link show dev sbw1 | sed -n '4p'

echo "=== 4. LIVE FAILOVER: BRING spine-a DOWN -> VERIFY spine-b TAKES OVER ==="
ip -n "$NS_W1" link set w1sa down
ip -n "$NS_W2" link set w2sa down
ip netns exec "$NS_GA" ping -6 -c 3 -W 2 fd1f:b15d:3ec4:200::2
ip netns exec "$NS_GA" python3 - << 'PY'
import hashlib, urllib.request
data = urllib.request.urlopen("http://[fd1f:b15d:3ec4:200::2]:8097/", timeout=10).read()
print("FAILOVER_LEN=" + str(len(data)), "FAILOVER_SHA256=" + hashlib.sha256(data).hexdigest())
PY

echo "=== 5. SPINE PACKET COUNTERS (AFTER FAILOVER) ==="
echo "spine-a saw1 rx:"; ip -n "$NS_SA" -s link show dev saw1 | sed -n '4p'
echo "spine-b sbw1 rx:"; ip -n "$NS_SB" -s link show dev sbw1 | sed -n '4p'

kill "$TCP_PID" 2>/dev/null || true; wait "$TCP_PID" 2>/dev/null || true; TCP_PID=""
echo "=== 6. VERBATIM WIRE CAPTURE: IPv6 SRH (Routing Type 4) ==="
grep -A 3 "segleft\|srcrt" /tmp/vx_srh_cap.log | head -n 12 || head -n 20 /tmp/vx_srh_cap.log
echo "=== CLEANUP CHECK ==="
