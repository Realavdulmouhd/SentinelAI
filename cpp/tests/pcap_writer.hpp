#pragma once

// Writes synthetic classic PCAP files for capture reader tests.

#include "packet_builder.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>

namespace sentinel::test {

inline constexpr std::uint32_t kMagicMicro = 0xa1b2c3d4;
inline constexpr std::uint32_t kMagicNano = 0xa1b23c4d;
inline constexpr std::uint32_t kLinkEthernet = 1;
inline constexpr std::uint32_t kLinkRaw = 101;

inline void put16le(Bytes& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(v >> 8U));
}

inline void put32le(Bytes& out, std::uint32_t v) {
    put16le(out, static_cast<std::uint16_t>(v & 0xFFFFU));
    put16le(out, static_cast<std::uint16_t>(v >> 16U));
}

struct Record {
    std::uint32_t seconds;
    std::uint32_t fraction;  // Microseconds or nanoseconds, depending on the magic number.
    Bytes frame;
    std::uint32_t wire_length{0};  // 0 means the frame length.
};

inline Bytes pcap_file(const std::vector<Record>& records, std::uint32_t magic = kMagicMicro,
                       std::uint32_t link = kLinkEthernet, std::uint32_t snaplen = 65535) {
    Bytes out;
    put32le(out, magic);
    put16le(out, 2);
    put16le(out, 4);
    put32le(out, 0);
    put32le(out, 0);
    put32le(out, snaplen);
    put32le(out, link);
    for (const auto& r : records) {
        put32le(out, r.seconds);
        put32le(out, r.fraction);
        put32le(out, static_cast<std::uint32_t>(r.frame.size()));
        put32le(out, r.wire_length != 0 ? r.wire_length : static_cast<std::uint32_t>(r.frame.size()));
        append(out, r.frame);
    }
    return out;
}

inline std::string write_temp(const std::string& name, const Bytes& content) {
    const auto path = std::filesystem::temp_directory_path() / ("sentinel_test_" + name);
    std::ofstream file{path, std::ios::binary};
    file.write(reinterpret_cast<const char*>(content.data()),  // NOLINT: byte buffer to ostream
               static_cast<std::streamsize>(content.size()));
    return path.string();
}

}  // namespace sentinel::test
