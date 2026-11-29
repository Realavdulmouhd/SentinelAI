# ADR-0002: libpcap for capture input, project code for header decoding

- Status: Accepted
- Date: 2026-11-29

## Context

The extractor reads captures and decodes Ethernet, IPv4, IPv6, TCP, UDP and ICMP headers from
untrusted bytes. Feature semantics must be exact and documented: how truncated packets, fragments
and VLAN tags are treated changes flow counts and byte totals, which matters for C1.

## Options

| Option | Licence | Assessment |
| --- | --- | --- |
| libpcap + project decoder | BSD-3-Clause (libpcap) | Small dependency. Decoding rules are fully visible and testable. The project carries the memory-safety risk of its own parser. |
| PcapPlusPlus | Unlicense | Broad protocol coverage and active maintenance. Larger build. Its handling of malformed and truncated packets would itself need auditing to state feature semantics. |
| libtins | BSD-2-Clause | Clean C++ API. Release activity has slowed; less suitable as a long-term base. |
| Wireshark dissectors (libwireshark) | GPL-2.0-or-later | Most complete decoder available. Linking it would impose GPL terms on the extractor; heavy runtime. |
| Zeek as extractor | BSD-3-Clause | Mature flow logs (`conn.log`). Its fixed feature set and timeout semantics would replace ours, which removes the extractor variable from C1. Heavy to deploy on free compute. |
| nProbe | Commercial | Produces the NF-v3 features. Not open source; usable only as the reference extractor through its published datasets. |

## Decision

Read captures with libpcap. Decode headers with project code limited to the
[protocol support matrix](../protocol-support.md).

## Reasons

- The supported protocol set is small and stable; each header is a fixed layout with a few
  length fields.
- Owning the decoder makes every counting rule explicit, which C1 depends on.
- Writing the decoder is part of the project's teaching purpose; the risk is controlled below
  rather than avoided.

## Risk controls

- All reads go through a bounds-checked reader over `std::span<const std::uint8_t>`; no pointer
  arithmetic on packet data outside it.
- Unit tests for every length rule, including zero-length and one-byte-short inputs.
- libFuzzer target on the decoder, run in CI with AddressSanitizer and UndefinedBehaviorSanitizer.
- Differential tests: packet and byte counts per flow compared with `tshark` and Zeek on the same
  captures. Both run as external tools, so their licences do not affect SentinelAI.

## Revisit when

- The protocol matrix grows to include tunnels or application-layer parsing: evaluate
  PcapPlusPlus again.
- Fuzzing or differential testing finds defects at a rate that suggests the decoder is not
  converging.
