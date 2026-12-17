#include <sentinel/capture.hpp>

#include <pcap/pcap.h>

#include <array>

namespace sentinel {

void CaptureReader::Closer::operator()(pcap* handle) const noexcept {
    if (handle != nullptr) {
        pcap_close(handle);
    }
}

CaptureReader::CaptureReader(const std::string& path) {
    std::array<char, PCAP_ERRBUF_SIZE> errbuf{};
    // Nanosecond precision makes libpcap scale microsecond files up, so timestamps from every
    // input share one unit.
    handle_.reset(pcap_open_offline_with_tstamp_precision(path.c_str(), PCAP_TSTAMP_PRECISION_NANO,
                                                          errbuf.data()));
    if (!handle_) {
        throw CaptureError("cannot open capture " + path + ": " + errbuf.data());
    }
    link_type_ = pcap_datalink(handle_.get());
    if (link_type_ != DLT_EN10MB) {
        const char* name = pcap_datalink_val_to_name(link_type_);
        throw CaptureError("unsupported link type " + std::to_string(link_type_) + " (" +
                           (name != nullptr ? name : "unknown") + ") in " + path);
    }
    const int snap = pcap_snapshot(handle_.get());
    snap_length_ = snap > 0 ? static_cast<std::size_t>(snap) : 0;
}

std::variant<CapturedPacket, CaptureEnd> CaptureReader::next() {
    if (finished_) {
        return end_;
    }
    pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;
    const int rc = pcap_next_ex(handle_.get(), &header, &data);
    if (rc != 1) {
        finished_ = true;
        if (rc == PCAP_ERROR_BREAK) {
            end_ = CaptureEnd::end_of_file;
        } else {
            error_ = pcap_geterr(handle_.get());
            // libpcap reports a cut-off record as a read error whose message names truncation.
            end_ = error_.find("truncated") != std::string::npos ? CaptureEnd::truncated_file
                                                                 : CaptureEnd::read_error;
        }
        return end_;
    }

    const std::int64_t ts = static_cast<std::int64_t>(header->ts.tv_sec) * 1'000'000'000 +
                            static_cast<std::int64_t>(header->ts.tv_usec);
    if (stats_.packets == 0) {
        stats_.first_timestamp_ns = ts;
    } else if (ts < stats_.last_timestamp_ns) {
        ++stats_.timestamp_regressions;
    }
    stats_.last_timestamp_ns = ts;
    ++stats_.packets;
    stats_.captured_bytes += header->caplen;
    stats_.wire_bytes += header->len;
    return CapturedPacket{
        ts,
        header->len,
        std::span<const std::uint8_t>{data, header->caplen},
    };
}

}  // namespace sentinel
