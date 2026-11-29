#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace sentinel {

enum class DecodeStatus : std::uint8_t {
    ok,
    truncated,    // A header extends past the captured bytes (snap length or capture loss).
    malformed,    // Header fields contradict each other or the frame length.
    unsupported,  // Valid traffic outside the protocol support matrix.
};

enum class DecodeReason : std::uint8_t {
    none,
    capture_exceeds_wire_length,
    ethernet_truncated,
    vlan_truncated,
    vlan_depth_exceeded,
    ethertype_unsupported,
    ipv4_truncated,
    ipv4_bad_version,
    ipv4_bad_header_length,
    ipv4_bad_total_length,
    ipv6_truncated,
    ipv6_bad_version,
    ipv6_bad_payload_length,
    ipv6_jumbogram,
    ipv6_extension_chain_too_long,
    ipv6_extension_truncated,
    ipv6_extension_malformed,
    tiny_fragment,
    transport_exceeds_datagram,
    tcp_truncated,
    tcp_bad_data_offset,
    udp_truncated,
    udp_bad_length,
    icmp_truncated,
};

[[nodiscard]] std::string_view to_string(DecodeStatus status) noexcept;
[[nodiscard]] std::string_view to_string(DecodeReason reason) noexcept;

enum class NetworkProtocol : std::uint8_t { none, ipv4, ipv6 };

// IPv4 addresses occupy the first four bytes; the rest are zero.
struct IpAddress {
    std::array<std::uint8_t, 16> bytes{};

    friend constexpr bool operator==(const IpAddress&, const IpAddress&) = default;
};

inline constexpr std::uint8_t kProtoIcmp = 1;
inline constexpr std::uint8_t kProtoTcp = 6;
inline constexpr std::uint8_t kProtoUdp = 17;
inline constexpr std::uint8_t kProtoIcmpV6 = 58;

inline constexpr std::size_t kMaxVlanTags = 2;
inline constexpr std::size_t kMaxIpv6ExtensionHeaders = 8;

struct DecodedPacket {
    DecodeStatus status{DecodeStatus::ok};
    DecodeReason reason{DecodeReason::none};

    std::uint8_t vlan_count{0};
    std::array<std::uint16_t, kMaxVlanTags> vlan_ids{};
    std::uint16_t ethertype{0};

    NetworkProtocol network{NetworkProtocol::none};
    IpAddress src{};
    IpAddress dst{};
    std::uint8_t protocol{0};  // IPv4 protocol or the final IPv6 next-header value.
    std::uint8_t ttl{0};       // IPv4 TTL or IPv6 hop limit.
    // IP datagram length from the header fields, independent of the snap length.
    std::uint32_t ip_length{0};

    bool is_fragment{false};
    bool is_first_fragment{false};
    std::uint32_t fragment_id{0};

    // Set when a transport header was decoded. Non-first fragments never have one.
    bool has_transport{false};
    std::uint16_t src_port{0};
    std::uint16_t dst_port{0};
    std::uint8_t icmp_type{0};
    std::uint8_t icmp_code{0};
    std::uint8_t tcp_flags{0};
    std::uint32_t tcp_seq{0};
    std::uint32_t tcp_ack{0};
    std::uint16_t tcp_window{0};
    // Transport payload length from header length fields, not from captured bytes. For a first
    // fragment it covers the bytes carried in that fragment only.
    std::uint32_t payload_length{0};
};

// Decodes an Ethernet II frame. `captured` holds the bytes stored in the capture; `wire_length`
// is the original frame length from the capture record. Never reads outside `captured`.
[[nodiscard]] DecodedPacket decode_ethernet(std::span<const std::uint8_t> captured,
                                            std::size_t wire_length) noexcept;

}  // namespace sentinel
