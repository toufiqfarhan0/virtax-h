#!/usr/bin/env python3
"""Independent RFC 4861 / RFC 4862 / RFC 4443 / RFC 8106 wire-format verifier.

Runs completely independently of both Rust (`vx-ipv6-core`) and TypeScript (`web/src/lib/ipv6.ts`):
1. Invokes the real `vx-ipv6` CLI (`ndp <seed> <net> <machine>`).
2. Parses the emitted 32-byte NA and 88-byte RA hex frames byte-by-byte using Python stdlib.
3. Recomputes the RFC 4443 ICMPv6 pseudo-header checksum from scratch and asserts 0x0000.
4. Verifies RA flags (`A=1, L=0`), Option 5 MTU (`1450`), and Option 25 RDNSS (`fe80::1`).
5. Optionally cross-checks with open-source `scapy` if installed in the environment.
"""

from __future__ import annotations

import ipaddress
import re
import struct
import subprocess
import sys


def icmpv6_checksum(src: bytes, dst: bytes, payload: bytes) -> int:
    pseudo = src + dst + struct.pack("!I3xB", len(payload), 58)
    data = pseudo + payload
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def parse_cli_output(seed: str, net_idx: int, machine_idx: int) -> dict[str, str]:
    proc = subprocess.run(
        [
            "cargo",
            "run",
            "--quiet",
            "--bin",
            "vx-ipv6",
            "--",
            "ndp",
            seed,
            str(net_idx),
            str(machine_idx),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    out = proc.stdout
    fields: dict[str, str] = {}
    for line in out.splitlines():
        m = re.match(r"^\s*([a-z0-9_]+):\s*(.+?)\s*$", line)
        if m:
            fields[m.group(1)] = m.group(2)
    return fields


def verify_na(frame: bytes, gw: bytes, guest_ll: bytes, guest_ula: bytes) -> None:
    assert len(frame) == 32, f"NA must be 32 bytes, got {len(frame)}"
    icmp_type, code, _csum, flags = struct.unpack("!BBHI", frame[:8])
    assert icmp_type == 136, f"NA type must be 136, got {icmp_type}"
    assert code == 0, f"NA code must be 0, got {code}"
    # R=1 (0x80000000), S=1 (0x40000000), O=1 (0x20000000)
    assert (flags & 0xE0000000) == 0xE0000000, f"NA R/S/O flags invalid: {flags:#x}"
    target = frame[8:24]
    assert target == guest_ula, f"NA target {target.hex()} != guest ULA {guest_ula.hex()}"
    opt_type, opt_len = struct.unpack("!BB", frame[24:26])
    assert opt_type == 2 and opt_len == 1, f"NA Target LL option invalid: ({opt_type}, {opt_len})"
    ck = icmpv6_checksum(gw, guest_ll, frame)
    assert ck == 0, f"NA RFC 4443 checksum did not fold to 0: {ck:#06x}"
    print(f"PASS: NA 32B decoded (type=136, R=1,S=1,O=1, opt2=8B, csum=0x0000)")


def verify_ra(frame: bytes, gw: bytes, guest_ll: bytes, expected_prefix: ipaddress.IPv6Network) -> None:
    assert len(frame) == 88, f"RA must be 88 bytes, got {len(frame)}"
    icmp_type, code, _csum, hop_limit, ra_flags, lifetime = struct.unpack("!BBHBBH", frame[:8])
    assert icmp_type == 134, f"RA type must be 134, got {icmp_type}"
    assert code == 0, f"RA code must be 0, got {code}"
    assert hop_limit == 64, f"RA hop_limit unexpected: {hop_limit}"
    assert lifetime > 0, f"RA router lifetime must be > 0, got {lifetime}"

    # Walk TLV options starting at offset 16
    offset = 16
    seen = set()
    while offset < len(frame):
        opt_type, opt_len = struct.unpack("!BB", frame[offset : offset + 2])
        byte_len = opt_len * 8
        assert byte_len >= 8 and offset + byte_len <= len(frame), f"Malformed RA option at {offset}"
        body = frame[offset : offset + byte_len]
        seen.add(opt_type)

        if opt_type == 5:  # MTU
            mtu = struct.unpack("!I", body[4:8])[0]
            assert mtu == 1450, f"RA Option 5 MTU must be 1450, got {mtu}"
        elif opt_type == 3:  # Prefix Information
            prefix_len, pio_flags = struct.unpack("!BB", body[2:4])
            # L=0 (bit 7 clear -> no L2 bridge), A=1 (bit 6 set -> autonomous SLAAC)
            assert (pio_flags & 0x80) == 0, f"RA PIO L-flag must be 0 (routed tap), got {pio_flags:#x}"
            assert (pio_flags & 0x40) == 0x40, f"RA PIO A-flag must be 1 (SLAAC), got {pio_flags:#x}"
            pio_prefix = ipaddress.IPv6Address(body[16:32])
            assert prefix_len == 64 and pio_prefix == expected_prefix.network_address, (
                f"RA PIO prefix mismatch: {pio_prefix}/{prefix_len} != {expected_prefix}"
            )
        elif opt_type == 25:  # RDNSS (RFC 8106)
            rdnss_ip = ipaddress.IPv6Address(body[8:24])
            assert str(rdnss_ip) == "fe80::1", f"RA Option 25 RDNSS must be fe80::1, got {rdnss_ip}"

        offset += byte_len

    assert {1, 3, 5, 25}.issubset(seen), f"RA missing expected options: saw {sorted(seen)}"
    ck = icmpv6_checksum(gw, guest_ll, frame)
    assert ck == 0, f"RA RFC 4443 checksum did not fold to 0: {ck:#06x}"
    print(f"PASS: RA 88B decoded (type=134, A=1,L=0, opt5=MTU 1450, opt25=fe80::1, csum=0x0000)")


def optional_scapy_check(na: bytes, ra: bytes) -> None:
    try:
        from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6ND_RA  # type: ignore
    except ImportError:
        print("INFO: scapy not installed (optional cross-check skipped; stdlib verifier passed)")
        return
    p_na = ICMPv6ND_NA(na)
    p_ra = ICMPv6ND_RA(ra)
    assert p_na.type == 136 and p_na.R == 1 and p_na.S == 1 and p_na.O == 1
    assert p_ra.type == 134
    print("PASS: scapy cross-decoded ICMPv6ND_NA and ICMPv6ND_RA")


def main() -> int:
    seed = sys.argv[1] if len(sys.argv) > 1 else "virtax-prod-eu"
    fields = parse_cli_output(seed, 1, 1)

    na_raw = fields.get("na_bytes", "")
    ra_raw = fields.get("ra_bytes", "")
    if not na_raw or not ra_raw:
        print(f"FAIL: missing na_bytes/ra_bytes in CLI output; keys={sorted(fields.keys())}")
        return 1
    na_hex = na_raw.split()[0]
    ra_hex = ra_raw.split()[0]

    guest_ula = ipaddress.IPv6Address(fields["guest_ula"].split("/")[0]).packed
    guest_ll = ipaddress.IPv6Address(fields["guest_ll"].split("/")[0]).packed
    gw = ipaddress.IPv6Address("fe80::1").packed
    # Derive expected /64 prefix directly from guest_ula
    expected_prefix = ipaddress.IPv6Network(f"{fields['guest_ula'].split('/')[0]}/64", strict=False)

    na = bytes.fromhex(na_hex)
    ra = bytes.fromhex(ra_hex)

    verify_na(na, gw, guest_ll, guest_ula)
    verify_ra(ra, gw, guest_ll, expected_prefix)
    optional_scapy_check(na, ra)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
