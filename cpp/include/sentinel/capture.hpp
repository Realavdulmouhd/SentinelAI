#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>

struct pcap;

namespace sentinel {

struct CapturedPacket {
    std::int64_t timestamp_ns;  // From the capture record; nanoseconds since the Unix epoch.
    std::size_t wire_length;    // Original frame length.
    // Valid until the next call to CaptureReader::next().
    std::span<const std::uint8_t> data;
};

enum class CaptureEnd : std::uint8_t {
    end_of_file,
    truncated_file,  // A record header or body is cut off; the capture ended mid-write.
    read_error,
};

struct CaptureStats {
    std::uint64_t packets{0};
    std::uint64_t captured_bytes{0};
    std::uint64_t wire_bytes{0};
    std::uint64_t timestamp_regressions{0};  // Records whose timestamp precedes the previous one.
    std::int64_t first_timestamp_ns{0};
    std::int64_t last_timestamp_ns{0};
};

class CaptureError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Reads PCAP and PCAPNG files through libpcap. Only Ethernet captures are accepted, matching the
// decoder's support; other link types are rejected when the file is opened.
class CaptureReader {
public:
    // Throws CaptureError if the file cannot be opened or uses an unsupported link type.
    explicit CaptureReader(const std::string& path);

    CaptureReader(const CaptureReader&) = delete;
    CaptureReader& operator=(const CaptureReader&) = delete;
    CaptureReader(CaptureReader&&) noexcept = default;
    CaptureReader& operator=(CaptureReader&&) noexcept = default;
    ~CaptureReader() = default;

    // Returns the next packet, or why reading stopped. After a CaptureEnd every call returns it
    // again.
    std::variant<CapturedPacket, CaptureEnd> next();

    [[nodiscard]] int link_type() const noexcept { return link_type_; }
    [[nodiscard]] std::size_t snap_length() const noexcept { return snap_length_; }
    [[nodiscard]] const CaptureStats& stats() const noexcept { return stats_; }
    // libpcap's message for the last read error or truncation, empty otherwise.
    [[nodiscard]] std::string_view error() const noexcept { return error_; }

private:
    struct Closer {
        void operator()(pcap* handle) const noexcept;
    };
    std::unique_ptr<pcap, Closer> handle_;
    int link_type_{0};
    std::size_t snap_length_{0};
    CaptureStats stats_{};
    std::string error_;
    bool finished_{false};
    CaptureEnd end_{CaptureEnd::end_of_file};
};

}  // namespace sentinel
