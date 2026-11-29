#pragma once

// Builds synthetic frames for decoder tests. Checksums are left at zero because the decoder does
// not verify them.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace sentinel::test {

using Bytes = std::vector<std::uint8_t>;

inline void put16(Bytes& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8U));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

inline void put32(Bytes& out, std::uint32_t value) {
    put16(out, static_cast<std::uint16_t>(value >> 16U));
    put16(out, static_cast<std::uint16_t>(value & 0xFFFFU));
}

inline void append(Bytes& out, const Bytes& tail) { out.insert(out.end(), tail.begin(), tail.end()); }

inline Bytes ethernet(std::uint16_t ethertype, const Bytes& payload,
                      const std::vector<std::uint16_t>& vlan_ids = {}) {
    Bytes out{0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x02};
    for (const std::uint16_t id : vlan_ids) {
        put16(out, 0x8100);
        put16(out, id);
    }
    put16(out, ethertype);
    append(out, payload);
    return out;
}

struct Ipv4 {
    std::uint8_t protocol{6};
    std::uint8_t version{4};
    std::uint8_t ihl{5};
    std::uint16_t flags_offset{0x4000};  // Don't Fragment
    std::uint16_t id{0x1234};
    std::optional<std::uint16_t> total_length{};
};

inline Bytes ipv4(const Ipv4& spec, const Bytes& payload) {
    const std::size_t header = std::size_t{spec.ihl} * 4U;
    Bytes out;
    out.push_back(
        static_cast<std::uint8_t>((unsigned{spec.version} << 4U) | (unsigned{spec.ihl} & 0x0FU)));
    out.push_back(0);
    put16(out, spec.total_length.value_or(static_cast<std::uint16_t>(
                   (header < 20 ? 20 : header) + payload.size())));
    put16(out, spec.id);
    put16(out, spec.flags_offset);
    out.push_back(64);
    out.push_back(spec.protocol);
    put16(out, 0);
    append(out, {192, 0, 2, 1});
    append(out, {198, 51, 100, 7});
    for (std::size_t i = 20; i < header; ++i) {
        out.push_back(1);  // NOP options
    }
    append(out, payload);
    return out;
}

inline Bytes tcp(std::uint16_t src_port, std::uint16_t dst_port, std::uint8_t flags,
                 std::size_t payload = 0, std::uint8_t offset_words = 5) {
    Bytes out;
    put16(out, src_port);
    put16(out, dst_port);
    put32(out, 1000);
    put32(out, 2000);
    out.push_back(static_cast<std::uint8_t>(offset_words << 4U));
    out.push_back(flags);
    put16(out, 65535);
    put32(out, 0);  // Checksum and urgent pointer
    for (std::size_t i = 20; i < std::size_t{offset_words} * 4U; ++i) {
        out.push_back(1);
    }
    out.resize(out.size() + payload, 0xAB);
    return out;
}

inline Bytes udp(std::uint16_t src_port, std::uint16_t dst_port, std::size_t payload,
                 std::optional<std::uint16_t> length = std::nullopt) {
    Bytes out;
    put16(out, src_port);
    put16(out, dst_port);
    put16(out, length.value_or(static_cast<std::uint16_t>(8 + payload)));
    put16(out, 0);
    out.resize(out.size() + payload, 0xCD);
    return out;
}

inline Bytes icmp(std::uint8_t type, std::uint8_t code, std::size_t payload = 0) {
    Bytes out{type, code, 0, 0};
    out.resize(out.size() + payload, 0);
    return out;
}

inline Bytes ipv6(std::uint8_t next_header, const Bytes& payload,
                  std::optional<std::uint16_t> payload_length = std::nullopt,
                  std::uint8_t version = 6) {
    Bytes out{static_cast<std::uint8_t>(version << 4U), 0, 0, 0};
    put16(out, payload_length.value_or(static_cast<std::uint16_t>(payload.size())));
    out.push_back(next_header);
    out.push_back(64);
    Bytes src(16, 0);
    src[0] = 0x20;
    src[1] = 0x01;
    src[2] = 0x0d;
    src[3] = 0xb8;
    src[15] = 1;
    Bytes dst = src;
    dst[15] = 2;
    append(out, src);
    append(out, dst);
    append(out, payload);
    return out;
}

// Hop-by-Hop, Routing or Destination Options header of (length_field + 1) * 8 bytes.
inline Bytes ipv6_option_header(std::uint8_t next_header, std::uint8_t length_field = 0) {
    Bytes out{next_header, length_field};
    out.resize((std::size_t{length_field} + 1U) * 8U, 0);
    return out;
}

inline Bytes ipv6_fragment_header(std::uint8_t next_header, std::uint16_t offset_units,
                                  bool more, std::uint32_t id) {
    Bytes out{next_header, 0};
    put16(out, static_cast<std::uint16_t>((unsigned{offset_units} << 3U) | (more ? 1U : 0U)));
    put32(out, id);
    return out;
}

}  // namespace sentinel::test
