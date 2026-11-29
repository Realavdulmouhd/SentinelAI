// sentinel-decode-stats: decode every packet of a capture and print counts as JSON.

#include <sentinel/capture.hpp>
#include <sentinel/decode.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <map>
#include <string>
#include <variant>

namespace {

std::string json_escape(std::string_view text) {
    std::string out;
    for (const char c : text) {
        if (c == '"' || c == '\\') {
            out += '\\';
            out += c;
        } else if (static_cast<unsigned char>(c) < 0x20) {
            std::array<char, 8> buf{};
            std::snprintf(buf.data(), buf.size(), "\\u%04x", static_cast<unsigned>(c));
            out += buf.data();
        } else {
            out += c;
        }
    }
    return out;
}

const char* end_name(sentinel::CaptureEnd end) {
    switch (end) {
        case sentinel::CaptureEnd::end_of_file: return "end_of_file";
        case sentinel::CaptureEnd::truncated_file: return "truncated_file";
        case sentinel::CaptureEnd::read_error: return "read_error";
    }
    return "unknown";
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s CAPTURE\n", argv[0]);
        return 2;
    }
    try {
        sentinel::CaptureReader reader{argv[1]};
        std::map<std::string, std::uint64_t> statuses;
        std::map<std::string, std::uint64_t> reasons;
        std::map<int, std::uint64_t> protocols;
        sentinel::CaptureEnd end{};
        while (true) {
            auto item = reader.next();
            if (const auto* stop = std::get_if<sentinel::CaptureEnd>(&item)) {
                end = *stop;
                break;
            }
            const auto& packet = std::get<sentinel::CapturedPacket>(item);
            const auto decoded = sentinel::decode_ethernet(packet.data, packet.wire_length);
            ++statuses[std::string{sentinel::to_string(decoded.status)}];
            if (decoded.reason != sentinel::DecodeReason::none) {
                ++reasons[std::string{sentinel::to_string(decoded.reason)}];
            }
            if (decoded.status == sentinel::DecodeStatus::ok) {
                ++protocols[decoded.protocol];
            }
        }
        const auto& s = reader.stats();
        std::printf("{\"link_type\":%d,\"snap_length\":%zu,\"end\":\"%s\",\"error\":\"%s\",",
                    reader.link_type(), reader.snap_length(), end_name(end),
                    json_escape(reader.error()).c_str());
        std::printf("\"packets\":%llu,\"captured_bytes\":%llu,\"wire_bytes\":%llu,",
                    static_cast<unsigned long long>(s.packets),
                    static_cast<unsigned long long>(s.captured_bytes),
                    static_cast<unsigned long long>(s.wire_bytes));
        std::printf("\"timestamp_regressions\":%llu,\"first_ns\":%lld,\"last_ns\":%lld,",
                    static_cast<unsigned long long>(s.timestamp_regressions),
                    static_cast<long long>(s.first_timestamp_ns),
                    static_cast<long long>(s.last_timestamp_ns));
        const auto dump = [](const char* name, const auto& counts, bool last) {
            std::printf("\"%s\":{", name);
            bool first = true;
            for (const auto& [key, value] : counts) {
                if constexpr (std::is_same_v<std::decay_t<decltype(key)>, int>) {
                    std::printf("%s\"%d\":%llu", first ? "" : ",", key,
                                static_cast<unsigned long long>(value));
                } else {
                    std::printf("%s\"%s\":%llu", first ? "" : ",", key.c_str(),
                                static_cast<unsigned long long>(value));
                }
                first = false;
            }
            std::printf("}%s", last ? "" : ",");
        };
        dump("status", statuses, false);
        dump("reasons", reasons, false);
        dump("protocols", protocols, true);
        std::printf("}\n");
        return end == sentinel::CaptureEnd::end_of_file ? 0 : 1;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 2;
    }
}
