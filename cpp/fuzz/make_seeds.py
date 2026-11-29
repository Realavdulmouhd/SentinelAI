"""Write synthetic seed frames for fuzz_decode.

Each seed is one byte of snap-length loss (see fuzz_decode.cpp) followed by an Ethernet frame.
Addresses come from the documentation ranges in RFC 5737 and RFC 3849.
"""

import struct
import sys
from pathlib import Path

MACS = bytes.fromhex("020000000001020000000002")
V4_SRC, V4_DST = bytes([192, 0, 2, 1]), bytes([198, 51, 100, 7])
V6_SRC = bytes.fromhex("20010db8000000000000000000000001")
V6_DST = bytes.fromhex("20010db8000000000000000000000002")


def ethernet(ethertype: int, payload: bytes, vlans: tuple[int, ...] = ()) -> bytes:
    tags = b"".join(struct.pack("!HH", 0x8100, vid) for vid in vlans)
    return MACS + tags + struct.pack("!H", ethertype) + payload


def ipv4(protocol: int, payload: bytes, flags_offset: int = 0x4000) -> bytes:
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 1, flags_offset, 64, protocol, 0)
    return header + V4_SRC + V4_DST + payload


def ipv6(next_header: int, payload: bytes) -> bytes:
    return struct.pack("!IHBB", 6 << 28, len(payload), next_header, 64) + V6_SRC + V6_DST + payload


def tcp(flags: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", 49152, 443, 1, 0, 5 << 4, flags, 65535, 0, 0) + payload


def udp(payload: bytes) -> bytes:
    return struct.pack("!HHHH", 5353, 5353, 8 + len(payload), 0) + payload


SEEDS = {
    "ipv4-tcp-syn": ethernet(0x0800, ipv4(6, tcp(0x02))),
    "ipv4-tcp-data-vlan": ethernet(0x0800, ipv4(6, tcp(0x18, b"x" * 32)), vlans=(10, 20)),
    "ipv4-udp": ethernet(0x0800, ipv4(17, udp(b"q" * 12))),
    "ipv4-icmp": ethernet(0x0800, ipv4(1, bytes([8, 0, 0, 0]) + b"p" * 8)),
    "ipv4-fragment": ethernet(0x0800, ipv4(17, b"f" * 24, flags_offset=0x0010)),
    "ipv6-tcp": ethernet(0x86DD, ipv6(6, tcp(0x02))),
    "ipv6-ext-udp": ethernet(
        0x86DD, ipv6(0, bytes([60, 0]) + bytes(6) + bytes([17, 0]) + bytes(6) + udp(b"d"))
    ),
    "ipv6-fragment": ethernet(0x86DD, ipv6(44, struct.pack("!BBHI", 17, 0, 1, 9) + udp(b"z" * 8))),
}


def main() -> None:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, frame in SEEDS.items():
        (out / f"{name}.bin").write_bytes(b"\x00" + frame)


if __name__ == "__main__":
    main()
