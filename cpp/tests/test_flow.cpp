#include <sentinel/flow.hpp>

#include <catch2/catch_approx.hpp>
#include <catch2/catch_test_macros.hpp>

#include <vector>

using namespace sentinel;

namespace {

constexpr std::uint8_t kFin = 0x01;
constexpr std::uint8_t kSyn = 0x02;
constexpr std::uint8_t kRst = 0x04;
constexpr std::uint8_t kAck = 0x10;
constexpr std::int64_t kSecond = 1'000'000'000;

IpAddress v4(std::uint8_t last) {
    IpAddress a;
    a.bytes = {10, 0, 0, last};
    return a;
}

DecodedPacket tcp(std::uint8_t src, std::uint16_t sport, std::uint8_t dst, std::uint16_t dport,
                  std::uint8_t flags, std::uint32_t payload = 0) {
    DecodedPacket p;
    p.network = NetworkProtocol::ipv4;
    p.src = v4(src);
    p.dst = v4(dst);
    p.protocol = kProtoTcp;
    p.has_transport = true;
    p.src_port = sport;
    p.dst_port = dport;
    p.tcp_flags = flags;
    p.tcp_window = static_cast<std::uint16_t>(1000 + src);
    p.payload_length = payload;
    p.ip_length = 40 + payload;
    return p;
}

struct Harness {
    std::vector<Flow> done;
    FlowTable table;
    explicit Harness(FlowConfig config = {})
        : table{config, [this](const Flow& f) { done.push_back(f); }} {}
};

}  // namespace

TEST_CASE("a TCP connection becomes one bidirectional flow") {
    Harness h;
    h.table.add(tcp(1, 40000, 2, 80, kSyn), 0);
    h.table.add(tcp(2, 80, 1, 40000, kSyn | kAck), 1'000'000);
    h.table.add(tcp(1, 40000, 2, 80, kAck), 2'000'000);
    h.table.add(tcp(1, 40000, 2, 80, kAck, 100), 3'000'000);
    h.table.add(tcp(2, 80, 1, 40000, kAck, 1400), 5'000'000);
    h.table.add(tcp(1, 40000, 2, 80, kFin | kAck), 6'000'000);
    h.table.add(tcp(2, 80, 1, 40000, kFin | kAck), 7'000'000);
    h.table.add(tcp(1, 40000, 2, 80, kAck), 8'000'000);  // Final ACK after both FINs.
    CHECK(h.done.empty());
    h.table.flush();

    REQUIRE(h.done.size() == 1);
    const Flow& f = h.done[0];
    CHECK(f.src == v4(1));
    CHECK(f.dst_port == 80);
    CHECK(f.fwd.packets == 5);
    CHECK(f.bwd.packets == 3);
    CHECK(f.fwd.payload_bytes == 100);
    CHECK(f.bwd.payload_bytes == 1400);
    CHECK(f.fwd.ip_bytes == 5 * 40 + 100);
    CHECK(f.fwd.initial_window == 1001);
    CHECK(f.bwd.initial_window == 1002);
    CHECK(f.fwd.syn == 1);
    CHECK(f.bwd.fin == 1);
    CHECK(f.last_ns - f.first_ns == 8'000'000);
    CHECK(f.flow_inter_arrival_us.count == 7);
    CHECK(f.flow_inter_arrival_us.max == Catch::Approx(2000.0));
    CHECK(f.end == FlowEnd::end_of_capture);
}

TEST_CASE("a closing flow ends as tcp_fin when idle or when a new SYN reuses the ports") {
    Harness h{FlowConfig{.idle_timeout_ns = 10 * kSecond}};
    h.table.add(tcp(1, 40000, 2, 80, kFin | kAck), 0);
    h.table.add(tcp(2, 80, 1, 40000, kFin | kAck), 1);
    h.table.add(tcp(1, 40000, 2, 80, kSyn), 2 * kSecond);
    REQUIRE(h.done.size() == 1);
    CHECK(h.done[0].end == FlowEnd::tcp_fin);
    CHECK(h.table.active() == 1);

    h.table.add(tcp(1, 40000, 2, 80, kFin | kAck), 3 * kSecond);
    h.table.add(tcp(2, 80, 1, 40000, kFin | kAck), 3 * kSecond);
    h.table.add(tcp(3, 1, 4, 2, kSyn), 30 * kSecond);  // Unrelated packet advances the clock.
    REQUIRE(h.done.size() == 2);
    CHECK(h.done[1].end == FlowEnd::tcp_fin);
}

TEST_CASE("a reset ends the flow immediately") {
    Harness h;
    h.table.add(tcp(1, 40000, 2, 80, kSyn), 0);
    h.table.add(tcp(2, 80, 1, 40000, kRst), 1);
    REQUIRE(h.done.size() == 1);
    CHECK(h.done[0].end == FlowEnd::tcp_rst);
    CHECK(h.table.active() == 0);
}

TEST_CASE("idle and active timeouts split flows") {
    SECTION("idle") {
        Harness h{FlowConfig{.idle_timeout_ns = 60 * kSecond}};
        h.table.add(tcp(1, 1, 2, 2, kAck), 0);
        h.table.add(tcp(1, 1, 2, 2, kAck), 61 * kSecond);
        REQUIRE(h.done.size() == 1);
        CHECK(h.done[0].end == FlowEnd::idle_timeout);
        CHECK(h.table.active() == 1);
    }
    SECTION("active") {
        Harness h{FlowConfig{.idle_timeout_ns = 60 * kSecond, .active_timeout_ns = 100 * kSecond}};
        for (int i = 0; i <= 12; ++i) {
            h.table.add(tcp(1, 1, 2, 2, kAck), i * 10 * kSecond);
        }
        REQUIRE(h.done.size() == 1);
        CHECK(h.done[0].end == FlowEnd::active_timeout);
        CHECK(h.done[0].fwd.packets == 11);
    }
}

TEST_CASE("the least recently active flow is evicted when the table is full") {
    Harness h{FlowConfig{.max_flows = 2}};
    h.table.add(tcp(1, 1, 2, 2, kAck), 0);
    h.table.add(tcp(3, 3, 4, 4, kAck), 1);
    h.table.add(tcp(1, 1, 2, 2, kAck), 2);  // Flow 1 becomes most recent.
    h.table.add(tcp(5, 5, 6, 6, kAck), 3);
    REQUIRE(h.done.size() == 1);
    CHECK(h.done[0].src == v4(3));
    CHECK(h.done[0].end == FlowEnd::evicted);
    CHECK(h.table.stats().flows_evicted == 1);
    CHECK(h.table.active() == 2);
}

TEST_CASE("an earlier timestamp is clamped and cannot expire flows early") {
    Harness h{FlowConfig{.idle_timeout_ns = 60 * kSecond}};
    h.table.add(tcp(1, 1, 2, 2, kAck), 100 * kSecond);
    h.table.add(tcp(3, 3, 4, 4, kAck), 150 * kSecond);
    h.table.add(tcp(1, 1, 2, 2, kAck), 90 * kSecond);
    CHECK(h.done.empty());
    h.table.flush();
    const Flow& f = h.done[0].src == v4(1) ? h.done[0] : h.done[1];
    CHECK(f.clamped_inter_arrivals == 1);
    CHECK(f.flow_inter_arrival_us.max == 0.0);
    CHECK(f.last_ns == 100 * kSecond);
}

TEST_CASE("packets without usable keys are counted, not assigned") {
    Harness h;
    DecodedPacket fragment = tcp(1, 0, 2, 0, 0);
    fragment.is_fragment = true;
    fragment.has_transport = false;
    h.table.add(fragment, 0);
    DecodedPacket broken = tcp(1, 1, 2, 2, kAck);
    broken.status = DecodeStatus::malformed;
    h.table.add(broken, 1);
    CHECK(h.table.active() == 0);
    CHECK(h.table.stats().packets_not_assigned == 2);
}

TEST_CASE("running statistics match direct computation") {
    RunningStats s;
    for (const double x : {2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0}) {
        s.add(x);
    }
    CHECK(s.count == 8);
    CHECK(s.mean == Catch::Approx(5.0));
    CHECK(s.stddev() == Catch::Approx(2.0));
    CHECK(s.min == 2.0);
    CHECK(s.max == 9.0);
}
