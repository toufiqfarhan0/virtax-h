#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Operator CLI for pinned vx-ipv6 & SRv6 eBPF maps under /sys/fs/bpf/virtax-net.

Uses direct Linux `bpf(2)` syscalls via ctypes (zero dependency on kernel-versioned
`bpftool` / `linux-tools` packages — works cleanly on custom kernels like 6.18.0-boxd6).

Usage:
  sudo python3 scripts/vx-ipv6-ctl.py status
  sudo python3 scripts/vx-ipv6-ctl.py egress everything|none|unset|rules
  sudo python3 scripts/vx-ipv6-ctl.py add-rule 0 allow 2606:4700:4700::/48 tcp 443 443
  sudo python3 scripts/vx-ipv6-ctl.py add-rule 1 deny ::/0 any 0 65535
  sudo python3 scripts/vx-ipv6-ctl.py clear-rule 0
  sudo python3 scripts/vx-ipv6-ctl.py add-node 0 fd00:99::/64
  sudo python3 scripts/vx-ipv6-ctl.py clear-node 0
"""

import ctypes
import ipaddress
import os
import platform
import struct
import sys

PIN_DIR = os.environ.get("VIRTAX_PIN_DIR", "/sys/fs/bpf/virtax-net")

REASONS = [
    "TOTAL_IPV6",
    "NON_IPV6",
    "DROP_MALFORMED",
    "DROP_SPOOF_MAC",
    "DROP_SPOOF_SRC_IP",
    "DROP_MULTICAST",
    "REPLY_RA",
    "REPLY_NA",
    "PASS_DAD_NS",
    "PASS_PMTUD",
    "PASS_GW_DNS",
    "DROP_GW_PORT",
    "DROP_NODE_GUARD",
    "PASS_EGRESS_ALLOW",
    "DROP_EGRESS_DENY",
    "MSS_CLAMPED",
    "DROP_ROGUE_ICMP",
    "DROP_EXT_HDR",
    "PASS_MLDV2",
    "PASS_GW_ECHO",
]

SRV6_STATS = [
    "WAY_0",
    "WAY_1",
    "WAY_2",
    "WAY_3",
    "WAY_4",
    "WAY_5",
    "WAY_6",
    "WAY_7",
    "BYPASS",
    "ACCEPT",
    "DROP_BAD_SRH",
    "DROP_NO_WAY",
    "DROP_SHORT",
    "LAST_WAY",
]

EGRESS_MODES = {"unset": 0, "none": 1, "everything": 2, "rules": 3}
PROTO_MAP = {"any": 0, "tcp": 6, "udp": 17, "icmp6": 58}

BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_OBJ_GET = 7
BPF_ANY = 0


def _nr_bpf() -> int:
    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64"):
        return 321
    if arch in ("aarch64", "arm64"):
        return 280
    raise RuntimeError(f"unsupported architecture for direct bpf(2): {arch}")


def _possible_cpus() -> int:
    try:
        with open("/sys/devices/system/cpu/possible", "r", encoding="utf-8") as fh:
            spec = fh.read().strip()
        total = 0
        for part in spec.split(","):
            if "-" in part:
                lo, hi = part.split("-", 1)
                total += int(hi) - int(lo) + 1
            elif part:
                total += 1
        return max(total, 1)
    except OSError:
        return os.cpu_count() or 1


class BpfMap:
    def __init__(self, path: str):
        self._libc = ctypes.CDLL("libc.so.6", use_errno=True)
        self._libc.syscall.restype = ctypes.c_long
        self._nr = _nr_bpf()
        self.path = path
        path_buf = ctypes.create_string_buffer(path.encode("utf-8"))
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("<QII", attr, 0, ctypes.addressof(path_buf), 0, 0)
        fd = self._libc.syscall(self._nr, BPF_OBJ_GET, attr, 128)
        if fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), path)
        self.fd = int(fd)

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def lookup(self, key: bytes, value_size: int) -> bytes:
        kbuf = ctypes.create_string_buffer(key, len(key))
        vbuf = ctypes.create_string_buffer(value_size)
        attr = ctypes.create_string_buffer(128)
        struct.pack_into(
            "<IIQQ",
            attr,
            0,
            self.fd,
            0,
            ctypes.addressof(kbuf),
            ctypes.addressof(vbuf),
        )
        rc = self._libc.syscall(self._nr, BPF_MAP_LOOKUP_ELEM, attr, 128)
        if rc != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), f"lookup {self.path}")
        return vbuf.raw

    def update(self, key: bytes, value: bytes):
        kbuf = ctypes.create_string_buffer(key, len(key))
        vbuf = ctypes.create_string_buffer(value, len(value))
        attr = ctypes.create_string_buffer(128)
        struct.pack_into(
            "<IIQQQ",
            attr,
            0,
            self.fd,
            0,
            ctypes.addressof(kbuf),
            ctypes.addressof(vbuf),
            BPF_ANY,
        )
        rc = self._libc.syscall(self._nr, BPF_MAP_UPDATE_ELEM, attr, 128)
        if rc != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), f"update {self.path}")


def prefix_and_mask(cidr: str):
    net = ipaddress.IPv6Network(cidr, strict=False)
    return net.network_address.packed, net.netmask.packed


def cmd_status():
    with BpfMap(os.path.join(PIN_DIR, "VX_EGRESS_CFG")) as m:
        raw = m.lookup(struct.pack("<I", 0), 4)
        mode_val = struct.unpack("<I", raw)[0]
    mode_name = {v: k for k, v in EGRESS_MODES.items()}.get(mode_val, f"unknown({mode_val})")
    print(f"VX_EGRESS_CFG: {mode_val} ({mode_name})")

    print("VX_REASONS:")
    with BpfMap(os.path.join(PIN_DIR, "VX_REASONS")) as m:
        for idx, name in enumerate(REASONS):
            val = struct.unpack("<Q", m.lookup(struct.pack("<I", idx), 8))[0]
            if val > 0 or idx in (0, 6, 7, 15):
                print(f"  [{idx:02d}] {name:<20} {val}")

    srv6_path = os.path.join(PIN_DIR, "VX_SRV6_STATS")
    if os.path.exists(srv6_path):
        ncpus = _possible_cpus()
        print(f"VX_SRV6_STATS (PerCpuArray, cpus={ncpus}, summed):")
        with BpfMap(srv6_path) as m:
            for idx, name in enumerate(SRV6_STATS):
                if idx == 13:
                    continue  # Skip per-CPU LAST_WAY marker (use per-way counters 0..7)
                raw = m.lookup(struct.pack("<I", idx), 8 * ncpus)
                vals = struct.unpack(f"<{ncpus}Q", raw)
                total = sum(vals)
                if total > 0 or idx in (8, 9):
                    print(f"  [{idx:02d}] {name:<16} {total}")

    taps_v6 = os.path.join(PIN_DIR, "taps-v6")
    if os.path.isdir(taps_v6):
        pins = sorted(os.listdir(taps_v6))
        print(f"taps-v6 ({len(pins)}): {', '.join(pins) if pins else 'none'}")


def cmd_egress(mode: str):
    if mode not in EGRESS_MODES:
        sys.exit(f"invalid mode {mode!r}; expected one of {list(EGRESS_MODES)}")
    with BpfMap(os.path.join(PIN_DIR, "VX_EGRESS_CFG")) as m:
        m.update(struct.pack("<I", 0), struct.pack("<I", EGRESS_MODES[mode]))
    print(f"OK: VX_EGRESS_CFG[0] = {EGRESS_MODES[mode]} ({mode})")


def cmd_add_rule(slot_s, action, cidr, proto_s, first_s, last_s):
    slot = int(slot_s)
    if not (0 <= slot < 32):
        sys.exit("slot must be 0..31")
    if action == "allow":
        allow = 1
    elif action == "deny":
        allow = 0
    else:
        sys.exit("action must be allow|deny")
    proto = PROTO_MAP[proto_s] if proto_s in PROTO_MAP else int(proto_s)
    if not (0 <= proto <= 255):
        sys.exit("proto must be 0..255 (or any|tcp|udp|icmp6)")
    first, last = int(first_s), int(last_s)
    if not (0 <= first <= last <= 65535):
        sys.exit("ports must satisfy 0 <= first <= last <= 65535")
    addr, mask = prefix_and_mask(cidr)
    # Matches #[repr(C)] Rule6 in patches/worker/ebpf/src/ndp_aya.rs (40 bytes).
    val = addr + mask + struct.pack("<BBHHBB", proto, allow, first, last, 1, 0)
    with BpfMap(os.path.join(PIN_DIR, "VX_EGRESS6")) as m:
        m.update(struct.pack("<I", slot), val)
    print(f"OK: VX_EGRESS6[{slot}] = {action} {cidr} proto={proto_s} ports={first_s}-{last_s}")


def cmd_clear_rule(slot_s):
    slot = int(slot_s)
    if not (0 <= slot < 32):
        sys.exit("slot must be 0..31")
    with BpfMap(os.path.join(PIN_DIR, "VX_EGRESS6")) as m:
        m.update(struct.pack("<I", slot), bytes(40))
    print(f"OK: cleared VX_EGRESS6[{slot}]")


def cmd_add_node(slot_s, cidr):
    slot = int(slot_s)
    if not (0 <= slot < 8):
        sys.exit("slot must be 0..7")
    addr, mask = prefix_and_mask(cidr)
    # Matches #[repr(C)] NodePrefix6 in ndp_aya.rs (40 bytes: 16 + 16 + 1 + 7 pad).
    val = addr + mask + struct.pack("<B7s", 1, b"\x00" * 7)
    with BpfMap(os.path.join(PIN_DIR, "VX_NODES6")) as m:
        m.update(struct.pack("<I", slot), val)
    print(f"OK: VX_NODES6[{slot}] = {cidr}")


def cmd_clear_node(slot_s):
    slot = int(slot_s)
    if not (0 <= slot < 8):
        sys.exit("slot must be 0..7")
    with BpfMap(os.path.join(PIN_DIR, "VX_NODES6")) as m:
        m.update(struct.pack("<I", slot), bytes(40))
    print(f"OK: cleared VX_NODES6[{slot}]")


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    cmd = sys.argv[1]
    if cmd == "status":
        cmd_status()
    elif cmd == "egress" and len(sys.argv) == 3:
        cmd_egress(sys.argv[2])
    elif cmd == "add-rule" and len(sys.argv) == 8:
        cmd_add_rule(*sys.argv[2:8])
    elif cmd == "clear-rule" and len(sys.argv) == 3:
        cmd_clear_rule(sys.argv[2])
    elif cmd == "add-node" and len(sys.argv) == 4:
        cmd_add_node(*sys.argv[2:4])
    elif cmd == "clear-node" and len(sys.argv) == 3:
        cmd_clear_node(sys.argv[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
