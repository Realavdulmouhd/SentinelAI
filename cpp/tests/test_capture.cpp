#include "pcap_writer.hpp"

#include <sentinel/capture.hpp>
#include <sentinel/decode.hpp>

#include <catch2/catch_test_macros.hpp>

#include <variant>

using namespace sentinel;
using namespace sentinel::test;

namespace {

Bytes syn_frame() {
    Ipv4 spec{};
    return ethernet(0x0800, ipv4(spec, tcp(49152, 443, 0x02)));
}

std::vector<CapturedPacket> read_all(CaptureReader& reader, CaptureEnd& end) {
    std::vector<CapturedPacket> out;
    while (true) {
        auto item = reader.next();
        if (const auto* stop = std::get_if<CaptureEnd>(&item)) {
            end = *stop;
            return out;
        }
        out.push_back(std::get<CapturedPacket>(item));
    }
}

}  // namespace

TEST_CASE("reads microsecond captures as nanoseconds") {
    const auto path = write_temp("micro.pcap", pcap_file({{1518775200, 250000, syn_frame()},
                                                          {1518775201, 1, syn_frame()}}));
    CaptureReader reader{path};
    CaptureEnd end{};
    const auto packets = read_all(reader, end);
    REQUIRE(end == CaptureEnd::end_of_file);
    REQUIRE(packets.size() == 2);
    CHECK(packets[0].timestamp_ns == 1518775200'250000000LL);
    CHECK(packets[1].timestamp_ns == 1518775201'000001000LL);
    CHECK(reader.link_type() == 1);
    CHECK(reader.stats().packets == 2);
    CHECK(reader.stats().timestamp_regressions == 0);
}

TEST_CASE("reads nanosecond captures without loss") {
    const auto path =
        write_temp("nano.pcap", pcap_file({{1518775200, 123456789, syn_frame()}}, kMagicNano));
    CaptureReader reader{path};
    CaptureEnd end{};
    const auto packets = read_all(reader, end);
    REQUIRE(packets.size() == 1);
    CHECK(packets[0].timestamp_ns == 1518775200'123456789LL);
}

TEST_CASE("packets decode through the capture reader") {
    const auto path = write_temp("decode.pcap", pcap_file({{1, 0, syn_frame()}}));
    CaptureReader reader{path};
    auto item = reader.next();
    REQUIRE(std::holds_alternative<CapturedPacket>(item));
    const auto& packet = std::get<CapturedPacket>(item);
    const auto decoded = decode_ethernet(packet.data, packet.wire_length);
    CHECK(decoded.status == DecodeStatus::ok);
    CHECK(decoded.dst_port == 443);
}

TEST_CASE("snap-length truncation keeps the wire length") {
    Bytes frame = ethernet(0x0800, ipv4({}, tcp(1, 2, 0x18, 1000)));
    const auto wire = static_cast<std::uint32_t>(frame.size());
    frame.resize(54);
    const auto path = write_temp("snap.pcap", pcap_file({{1, 0, frame, wire}}, kMagicMicro,
                                                       kLinkEthernet, 54));
    CaptureReader reader{path};
    CHECK(reader.snap_length() == 54);
    auto item = reader.next();
    REQUIRE(std::holds_alternative<CapturedPacket>(item));
    const auto& packet = std::get<CapturedPacket>(item);
    CHECK(packet.data.size() == 54);
    CHECK(packet.wire_length == wire);
    CHECK(decode_ethernet(packet.data, packet.wire_length).payload_length == 1000);
}

TEST_CASE("timestamp regressions are counted, not rejected") {
    const auto path = write_temp("order.pcap", pcap_file({{10, 0, syn_frame()},
                                                          {9, 0, syn_frame()},
                                                          {11, 0, syn_frame()}}));
    CaptureReader reader{path};
    CaptureEnd end{};
    CHECK(read_all(reader, end).size() == 3);
    CHECK(reader.stats().timestamp_regressions == 1);
}

TEST_CASE("a capture cut inside a record ends as truncated") {
    Bytes file = pcap_file({{1, 0, syn_frame()}, {2, 0, syn_frame()}});
    SECTION("inside the record body") {
        file.resize(file.size() - 10);
    }
    SECTION("inside the record header") {
        file.resize(24 + 16 + syn_frame().size() + 5);
    }
    const auto path = write_temp("cut.pcap", file);
    CaptureReader reader{path};
    CaptureEnd end{};
    const auto packets = read_all(reader, end);
    CHECK(packets.size() == 1);
    CHECK(end == CaptureEnd::truncated_file);
    CHECK_FALSE(reader.error().empty());
    // Further calls keep reporting the same end state.
    CHECK(std::get<CaptureEnd>(reader.next()) == CaptureEnd::truncated_file);
}

TEST_CASE("a file with only a global header is an empty capture") {
    const auto path = write_temp("empty.pcap", pcap_file({}));
    CaptureReader reader{path};
    CHECK(std::get<CaptureEnd>(reader.next()) == CaptureEnd::end_of_file);
    CHECK(reader.stats().packets == 0);
}

TEST_CASE("unsupported link types are rejected when opening") {
    const auto path = write_temp("raw.pcap", pcap_file({{1, 0, syn_frame()}}, kMagicMicro, kLinkRaw));
    CHECK_THROWS_AS(CaptureReader{path}, CaptureError);
}

TEST_CASE("files that are not captures are rejected") {
    CHECK_THROWS_AS(CaptureReader{write_temp("text.pcap", Bytes{'h', 'e', 'l', 'l', 'o'})},
                    CaptureError);
    CHECK_THROWS_AS(CaptureReader{"/nonexistent/sentinel.pcap"}, CaptureError);
}
