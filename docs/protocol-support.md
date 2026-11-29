# Protocol support

Revision 2, 2026-11-29. *Implemented* means decoded by `sentinel::decode_ethernet` and covered by
unit tests and the fuzz target. Flow aggregation rules are planned separately.

## Capture formats

| Format | Status | Notes |
| --- | --- | --- |
| PCAP, microsecond timestamps | implemented | Read through libpcap and scaled to nanoseconds |
| PCAP, nanosecond timestamps | implemented | Read without loss |
| PCAPNG | implemented | Read through libpcap; 33 of the 46 PCAPNG files in the tcpdump test corpus use Ethernet and are read, the rest are rejected for their link type |
| Cut-off files | implemented | Reading stops at the last complete record and reports `truncated_file` |
| Timestamp regressions | implemented | Counted per capture; records are kept in file order |

## Link layer

| Link type | Status | Notes |
| --- | --- | --- |
| Ethernet II (`DLT_EN10MB`) | implemented | The only link type the capture reader accepts; files with any other link type are rejected when opened. |
| Ethernet II header | implemented | 14-byte header; EtherType ≥ 0x0600 |
| IEEE 802.1Q and 802.1ad tags | implemented | Up to two stacked tags; VLAN IDs recorded; a third tag is reported as unsupported |
| IEEE 802.3 length field with LLC | unsupported | Type field < 0x0600; reported as unsupported |
| Linux cooked capture (`DLT_LINUX_SLL`, `SLL2`) | unsupported | Add if a selected dataset requires it |
| Raw IP (`DLT_RAW`) | unsupported | Add if a selected dataset requires it |

## Network layer

| Protocol | Status | Rules |
| --- | --- | --- |
| IPv4 | implemented | Version 4; IHL ≥ 5; header length ≤ captured bytes; header length ≤ total length ≤ frame length. Options skipped, not parsed. Header checksum not verified because checksum offload makes captured values unreliable. |
| IPv4 fragments | implemented, limited | No reassembly. First fragments yield their transport header; a first fragment too short for that header is malformed (RFC 1858). Non-first fragments carry no ports; their flow assignment is planned. |
| IPv6 | implemented | Fixed 40-byte header; payload length checked against the frame. Extension headers walked: Hop-by-Hop, Routing, Fragment, Destination Options, at most eight. AH, ESP and other next-header values end the walk and become the packet's protocol. Jumbograms are unsupported. |
| IPv6 fragments | implemented, limited | Same policy as IPv4. Atomic fragments are treated as unfragmented (RFC 6946). |
| ARP | unsupported | Counted |
| Tunnels (GRE, IP-in-IP, VXLAN, MPLS) | unsupported | Counted; the outer header is not treated as a flow |

## Transport layer

| Protocol | Status | Rules |
| --- | --- | --- |
| TCP | implemented | 5 ≤ data offset, header within the IP payload and the captured bytes; flags, window and sequence numbers recorded; options skipped |
| UDP | implemented | 8 ≤ length ≤ IP payload length for unfragmented datagrams; payload length taken from the UDP length field |
| ICMP, ICMPv6 | implemented | Type and code recorded; only ICMP over IPv4 and ICMPv6 over IPv6 are decoded. Type and code will replace ports in the flow key. |
| SCTP and others | not decoded | Addresses and protocol number recorded; no transport fields |

## Length semantics

Captured length (`caplen`) can be shorter than the original packet length because of the
capture's snap length. Headers are read only from captured bytes, but payload and packet sizes
used as features come from the IP and transport length fields, so a short snap length still
yields correct byte counts provided the headers themselves were captured. A header that extends
past `caplen` marks the packet as truncated; truncated packets are counted and excluded from flow
features.
