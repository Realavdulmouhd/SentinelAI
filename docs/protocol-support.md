# Protocol support

Revision 1, 2026-11-29. Status column: *planned* until the decoder implements and tests the row.

## Capture formats

| Format | Status | Notes |
| --- | --- | --- |
| PCAP, microsecond timestamps | planned | Through libpcap |
| PCAP, nanosecond timestamps | planned | Precision recorded in run metadata |
| PCAPNG | planned | libpcap reads single-interface files; multiple interfaces with different link types are rejected |

## Link layer

| Link type | Status | Notes |
| --- | --- | --- |
| Ethernet II (`DLT_EN10MB`) | planned | 14-byte header; EtherType ≥ 0x0600 |
| IEEE 802.1Q and 802.1ad tags | planned | Up to two stacked tags; deeper stacks counted as unsupported |
| IEEE 802.3 length field with LLC | unsupported | EtherType < 0x0600; counted |
| Linux cooked capture (`DLT_LINUX_SLL`, `SLL2`) | unsupported | Add if a selected dataset requires it |
| Raw IP (`DLT_RAW`) | unsupported | Add if a selected dataset requires it |

## Network layer

| Protocol | Status | Rules |
| --- | --- | --- |
| IPv4 | planned | Version 4; IHL ≥ 5; header length ≤ captured bytes; total length ≥ header length. Options skipped, not parsed. Header checksum not verified because checksum offload makes captured values unreliable. |
| IPv4 fragments | planned, limited | No reassembly. First fragments contribute their transport header; non-first fragments are counted per flow by addresses and protocol without ports. |
| IPv6 | planned | Fixed 40-byte header. Extension headers walked: Hop-by-Hop, Routing, Fragment, Destination Options, with a limit on the number of headers to bound work on hostile input. |
| IPv6 fragments | planned, limited | Same policy as IPv4 |
| ARP | unsupported | Counted |
| Tunnels (GRE, IP-in-IP, VXLAN, MPLS) | unsupported | Counted; the outer header is not treated as a flow |

## Transport layer

| Protocol | Status | Rules |
| --- | --- | --- |
| TCP | planned | Data offset ≥ 5 and within captured bytes; flags, window and sequence numbers recorded; options not parsed initially |
| UDP | planned | Length field checked against IP payload length |
| ICMP, ICMPv6 | planned | Type and code recorded; type and code form the flow key in place of ports |
| SCTP and others | unsupported | Flow keyed by addresses and protocol number only |

## Length semantics

Captured length (`caplen`) can be shorter than the original packet length because of the
capture's snap length. Headers are read only from captured bytes, but payload and packet sizes
used as features come from the IP and transport length fields, so a short snap length still
yields correct byte counts provided the headers themselves were captured. A header that extends
past `caplen` marks the packet as truncated; truncated packets are counted and excluded from flow
features.
