#include <sentinel/byte_reader.hpp>
#include <sentinel/decode.hpp>

#include <algorithm>

namespace sentinel {
namespace {

constexpr std::uint16_t kEtherTypeIpv4 = 0x0800;
constexpr std::uint16_t kEtherTypeIpv6 = 0x86DD;
constexpr std::uint16_t kEtherTypeVlan = 0x8100;
constexpr std::uint16_t kEtherTypeQinQ = 0x88A8;

constexpr std::size_t kMacPairLength = 12;
constexpr std::size_t kIpv4MinHeader = 20;
constexpr std::size_t kIpv6Header = 40;
constexpr std::size_t kTcpMinHeader = 20;
constexpr std::size_t kUdpHeader = 8;
constexpr std::size_t kIcmpHeader = 4;

constexpr std::uint8_t kIpv6HopByHop = 0;
constexpr std::uint8_t kIpv6Routing = 43;
constexpr std::uint8_t kIpv6Fragment = 44;
constexpr std::uint8_t kIpv6DestinationOptions = 60;

void fail(DecodedPacket& packet, DecodeStatus status, DecodeReason reason) noexcept {
    packet.status = status;
    packet.reason = reason;
}

// Rejects a transport header that does not fit in the IP payload declared by the header fields.
// In a first fragment this is the tiny-fragment attack described in RFC 1858.
void fail_exceeds_datagram(DecodedPacket& packet, DecodeReason otherwise) noexcept {
    fail(packet, DecodeStatus::malformed,
         packet.is_fragment ? DecodeReason::tiny_fragment : otherwise);
}

// `reader` starts at the transport header and covers the captured bytes of the IP payload, which
// can be shorter than `declared` (snap length) or longer (Ethernet padding). Lengths therefore
// come from `declared`; `reader.remaining()` only decides whether a header was captured.
void decode_transport(DecodedPacket& packet, ByteReader reader, std::size_t declared) noexcept {
    const bool icmp = (packet.protocol == kProtoIcmp && packet.network == NetworkProtocol::ipv4) ||
                      (packet.protocol == kProtoIcmpV6 && packet.network == NetworkProtocol::ipv6);

    if (packet.protocol == kProtoTcp) {
        if (declared < kTcpMinHeader) {
            return fail_exceeds_datagram(packet, DecodeReason::transport_exceeds_datagram);
        }
        if (reader.remaining() < kTcpMinHeader) {
            return fail(packet, DecodeStatus::truncated, DecodeReason::tcp_truncated);
        }
        packet.src_port = *reader.u16be();
        packet.dst_port = *reader.u16be();
        packet.tcp_seq = *reader.u32be();
        packet.tcp_ack = *reader.u32be();
        const std::size_t header = std::size_t{*reader.u8()} >> 4U << 2U;
        packet.tcp_flags = *reader.u8();
        packet.tcp_window = *reader.u16be();
        if (header < kTcpMinHeader) {
            return fail(packet, DecodeStatus::malformed, DecodeReason::tcp_bad_data_offset);
        }
        if (header > declared) {
            return fail_exceeds_datagram(packet, DecodeReason::tcp_bad_data_offset);
        }
        // 16 bytes are consumed; the checksum, urgent pointer and options are skipped.
        if (!reader.skip(header - 16)) {
            return fail(packet, DecodeStatus::truncated, DecodeReason::tcp_truncated);
        }
        packet.payload_length = static_cast<std::uint32_t>(declared - header);
        packet.has_transport = true;
        return;
    }

    if (packet.protocol == kProtoUdp) {
        if (declared < kUdpHeader) {
            return fail_exceeds_datagram(packet, DecodeReason::transport_exceeds_datagram);
        }
        if (reader.remaining() < kUdpHeader) {
            return fail(packet, DecodeStatus::truncated, DecodeReason::udp_truncated);
        }
        packet.src_port = *reader.u16be();
        packet.dst_port = *reader.u16be();
        const std::size_t length = *reader.u16be();
        if (length < kUdpHeader) {
            return fail(packet, DecodeStatus::malformed, DecodeReason::udp_bad_length);
        }
        // The UDP length covers the reassembled datagram, so in a fragment it may exceed the
        // bytes carried here; only an unfragmented datagram can be checked against it.
        if (packet.is_fragment) {
            packet.payload_length = static_cast<std::uint32_t>(declared - kUdpHeader);
        } else {
            if (length > declared) {
                return fail(packet, DecodeStatus::malformed, DecodeReason::udp_bad_length);
            }
            packet.payload_length = static_cast<std::uint32_t>(length - kUdpHeader);
        }
        packet.has_transport = true;
        return;
    }

    if (icmp) {
        if (declared < kIcmpHeader) {
            return fail_exceeds_datagram(packet, DecodeReason::transport_exceeds_datagram);
        }
        if (reader.remaining() < kIcmpHeader) {
            return fail(packet, DecodeStatus::truncated, DecodeReason::icmp_truncated);
        }
        packet.icmp_type = *reader.u8();
        packet.icmp_code = *reader.u8();
        packet.payload_length = static_cast<std::uint32_t>(declared - kIcmpHeader);
        packet.has_transport = true;
    }
    // Other protocols are keyed by addresses and protocol number only.
}

void decode_ipv4(DecodedPacket& packet, ByteReader reader, std::size_t l2_length,
                 std::size_t wire_length) noexcept {
    packet.network = NetworkProtocol::ipv4;
    if (reader.remaining() < kIpv4MinHeader) {
        return fail(packet, DecodeStatus::truncated, DecodeReason::ipv4_truncated);
    }
    const std::uint8_t version_ihl = *reader.u8();
    if (version_ihl >> 4U != 4U) {
        return fail(packet, DecodeStatus::malformed, DecodeReason::ipv4_bad_version);
    }
    const std::size_t header = std::size_t{version_ihl & 0x0FU} << 2U;
    if (header < kIpv4MinHeader) {
        return fail(packet, DecodeStatus::malformed, DecodeReason::ipv4_bad_header_length);
    }
    (void)reader.skip(1);  // DSCP and ECN
    const std::size_t total = *reader.u16be();
    packet.fragment_id = *reader.u16be();
    const std::uint16_t flags_offset = *reader.u16be();
    packet.ttl = *reader.u8();
    packet.protocol = *reader.u8();
    (void)reader.skip(2);  // Header checksum: unreliable in captures taken with checksum offload.
    std::copy_n(reader.bytes(4)->begin(), 4, packet.src.bytes.begin());
    std::copy_n(reader.bytes(4)->begin(), 4, packet.dst.bytes.begin());

    if (total < header || l2_length + total > wire_length) {
        return fail(packet, DecodeStatus::malformed, DecodeReason::ipv4_bad_total_length);
    }
    packet.ip_length = static_cast<std::uint32_t>(total);
    if (!reader.skip(header - kIpv4MinHeader)) {
        return fail(packet, DecodeStatus::truncated, DecodeReason::ipv4_truncated);
    }

    const bool more_fragments = (flags_offset & 0x2000U) != 0;
    const auto offset = static_cast<std::uint16_t>(flags_offset & 0x1FFFU);
    packet.is_fragment = more_fragments || offset != 0;
    packet.is_first_fragment = packet.is_fragment && offset == 0;
    if (packet.is_fragment && !packet.is_first_fragment) {
        return;
    }
    decode_transport(packet, reader, total - header);
}

void decode_ipv6(DecodedPacket& packet, ByteReader reader, std::size_t l2_length,
                 std::size_t wire_length) noexcept {
    packet.network = NetworkProtocol::ipv6;
    if (reader.remaining() < kIpv6Header) {
        return fail(packet, DecodeStatus::truncated, DecodeReason::ipv6_truncated);
    }
    const std::uint8_t version = *reader.u8() >> 4U;
    if (version != 6U) {
        return fail(packet, DecodeStatus::malformed, DecodeReason::ipv6_bad_version);
    }
    (void)reader.skip(3);  // Traffic class and flow label
    std::size_t remaining = *reader.u16be();
    std::uint8_t next = *reader.u8();
    packet.ttl = *reader.u8();
    std::copy_n(reader.bytes(16)->begin(), 16, packet.src.bytes.begin());
    std::copy_n(reader.bytes(16)->begin(), 16, packet.dst.bytes.begin());

    // A zero payload length with a Hop-by-Hop header signals a jumbogram (RFC 2675), whose real
    // length is in an option. Jumbograms cannot occur on Ethernet.
    if (remaining == 0 && next == kIpv6HopByHop) {
        return fail(packet, DecodeStatus::unsupported, DecodeReason::ipv6_jumbogram);
    }
    if (l2_length + kIpv6Header + remaining > wire_length) {
        return fail(packet, DecodeStatus::malformed, DecodeReason::ipv6_bad_payload_length);
    }
    packet.ip_length = static_cast<std::uint32_t>(kIpv6Header + remaining);

    for (std::size_t count = 0;; ++count) {
        const bool generic = next == kIpv6HopByHop || next == kIpv6Routing ||
                             next == kIpv6DestinationOptions;
        if (!generic && next != kIpv6Fragment) {
            break;
        }
        // Bounds the work an attacker can force with long chains of small headers.
        if (count == kMaxIpv6ExtensionHeaders) {
            return fail(packet, DecodeStatus::unsupported,
                        DecodeReason::ipv6_extension_chain_too_long);
        }
        if (remaining < 2) {
            return fail(packet, DecodeStatus::malformed, DecodeReason::ipv6_extension_malformed);
        }
        if (reader.remaining() < 2) {
            return fail(packet, DecodeStatus::truncated, DecodeReason::ipv6_extension_truncated);
        }
        const std::uint8_t following = *reader.u8();
        const std::uint8_t length_field = *reader.u8();
        // Fragment headers are always 8 bytes; their second byte is reserved.
        const std::size_t length =
            generic ? (std::size_t{length_field} + 1U) * 8U : std::size_t{8};
        if (length > remaining) {
            return fail(packet, DecodeStatus::malformed, DecodeReason::ipv6_extension_malformed);
        }
        if (reader.remaining() < length - 2) {
            return fail(packet, DecodeStatus::truncated, DecodeReason::ipv6_extension_truncated);
        }
        if (next == kIpv6Fragment) {
            const std::uint16_t offset_flags = *reader.u16be();
            packet.fragment_id = *reader.u32be();
            const auto offset = static_cast<std::uint16_t>(offset_flags >> 3U);
            // An atomic fragment (offset 0, M flag clear) is processed as an unfragmented
            // packet, as RFC 6946 requires.
            packet.is_fragment = offset != 0 || (offset_flags & 1U) != 0;
            packet.is_first_fragment = packet.is_fragment && offset == 0;
        } else {
            (void)reader.skip(length - 2);
        }
        remaining -= length;
        next = following;
    }

    packet.protocol = next;
    if (packet.is_fragment && !packet.is_first_fragment) {
        return;
    }
    decode_transport(packet, reader, remaining);
}

}  // namespace

DecodedPacket decode_ethernet(std::span<const std::uint8_t> captured,
                              std::size_t wire_length) noexcept {
    DecodedPacket packet;
    if (captured.size() > wire_length) {
        fail(packet, DecodeStatus::malformed, DecodeReason::capture_exceeds_wire_length);
        return packet;
    }

    ByteReader reader{captured};
    // MAC addresses are not retained: flows are keyed at the IP layer.
    if (!reader.skip(kMacPairLength) || reader.remaining() < 2) {
        fail(packet, DecodeStatus::truncated, DecodeReason::ethernet_truncated);
        return packet;
    }
    std::uint16_t ethertype = *reader.u16be();
    while (ethertype == kEtherTypeVlan || ethertype == kEtherTypeQinQ) {
        if (packet.vlan_count == kMaxVlanTags) {
            fail(packet, DecodeStatus::unsupported, DecodeReason::vlan_depth_exceeded);
            return packet;
        }
        if (reader.remaining() < 4) {
            fail(packet, DecodeStatus::truncated, DecodeReason::vlan_truncated);
            return packet;
        }
        const std::uint16_t tci = *reader.u16be();
        packet.vlan_ids[packet.vlan_count++] = static_cast<std::uint16_t>(tci & 0x0FFFU);
        ethertype = *reader.u16be();
    }
    packet.ethertype = ethertype;

    if (ethertype == kEtherTypeIpv4) {
        decode_ipv4(packet, reader, reader.offset(), wire_length);
    } else if (ethertype == kEtherTypeIpv6) {
        decode_ipv6(packet, reader, reader.offset(), wire_length);
    } else {
        // Includes IEEE 802.3 frames, whose type field holds a length (values below 0x0600).
        fail(packet, DecodeStatus::unsupported, DecodeReason::ethertype_unsupported);
    }
    return packet;
}

std::string_view to_string(DecodeStatus status) noexcept {
    switch (status) {
        case DecodeStatus::ok: return "ok";
        case DecodeStatus::truncated: return "truncated";
        case DecodeStatus::malformed: return "malformed";
        case DecodeStatus::unsupported: return "unsupported";
    }
    return "invalid";
}

std::string_view to_string(DecodeReason reason) noexcept {
    switch (reason) {
        case DecodeReason::none: return "none";
        case DecodeReason::capture_exceeds_wire_length: return "capture_exceeds_wire_length";
        case DecodeReason::ethernet_truncated: return "ethernet_truncated";
        case DecodeReason::vlan_truncated: return "vlan_truncated";
        case DecodeReason::vlan_depth_exceeded: return "vlan_depth_exceeded";
        case DecodeReason::ethertype_unsupported: return "ethertype_unsupported";
        case DecodeReason::ipv4_truncated: return "ipv4_truncated";
        case DecodeReason::ipv4_bad_version: return "ipv4_bad_version";
        case DecodeReason::ipv4_bad_header_length: return "ipv4_bad_header_length";
        case DecodeReason::ipv4_bad_total_length: return "ipv4_bad_total_length";
        case DecodeReason::tiny_fragment: return "tiny_fragment";
        case DecodeReason::ipv6_truncated: return "ipv6_truncated";
        case DecodeReason::ipv6_bad_version: return "ipv6_bad_version";
        case DecodeReason::ipv6_bad_payload_length: return "ipv6_bad_payload_length";
        case DecodeReason::ipv6_jumbogram: return "ipv6_jumbogram";
        case DecodeReason::ipv6_extension_chain_too_long: return "ipv6_extension_chain_too_long";
        case DecodeReason::ipv6_extension_truncated: return "ipv6_extension_truncated";
        case DecodeReason::ipv6_extension_malformed: return "ipv6_extension_malformed";
        case DecodeReason::transport_exceeds_datagram: return "transport_exceeds_datagram";
        case DecodeReason::tcp_truncated: return "tcp_truncated";
        case DecodeReason::tcp_bad_data_offset: return "tcp_bad_data_offset";
        case DecodeReason::udp_truncated: return "udp_truncated";
        case DecodeReason::udp_bad_length: return "udp_bad_length";
        case DecodeReason::icmp_truncated: return "icmp_truncated";
    }
    return "invalid";
}

}  // namespace sentinel
