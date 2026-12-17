#pragma once

#include <sentinel/decode.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <unordered_map>

namespace sentinel {

// Online mean and variance (Welford), with minimum and maximum.
struct RunningStats {
    std::uint64_t count{0};
    double mean{0.0};
    double m2{0.0};
    double min{0.0};
    double max{0.0};

    void add(double x) noexcept;
    [[nodiscard]] double variance() const noexcept;  // Population variance; 0 below two values.
    [[nodiscard]] double stddev() const noexcept;
};

// Canonical bidirectional key: the endpoint that compares lower is stored first, so both
// directions of a conversation map to one key.
struct FlowKey {
    IpAddress a{};
    IpAddress b{};
    std::uint16_t port_a{0};
    std::uint16_t port_b{0};
    std::uint8_t protocol{0};
    NetworkProtocol network{NetworkProtocol::none};

    friend bool operator==(const FlowKey&, const FlowKey&) = default;
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& key) const noexcept;
};

enum class FlowEnd : std::uint8_t { idle_timeout, active_timeout, tcp_fin, tcp_rst, evicted, end_of_capture };

[[nodiscard]] const char* to_string(FlowEnd end) noexcept;

// Statistics for one direction of a flow. Lengths are IP datagram lengths and transport payload
// lengths taken from header fields, so they do not depend on the snap length.
struct DirectionStats {
    std::uint64_t packets{0};
    std::uint64_t ip_bytes{0};
    std::uint64_t payload_bytes{0};
    RunningStats payload_length{};
    RunningStats inter_arrival_us{};
    std::int64_t last_ns{0};
    std::uint16_t initial_window{0};
    bool window_seen{false};
    std::uint32_t fin{0};
    std::uint32_t syn{0};
    std::uint32_t rst{0};
    std::uint32_t psh{0};
    std::uint32_t ack{0};
    std::uint32_t urg{0};
};

struct Flow {
    // Initiator: the source of the first packet seen. Forward means initiator to responder.
    IpAddress src{};
    IpAddress dst{};
    std::uint16_t src_port{0};
    std::uint16_t dst_port{0};
    std::uint8_t protocol{0};
    NetworkProtocol network{NetworkProtocol::none};
    std::int64_t first_ns{0};
    std::int64_t last_ns{0};
    DirectionStats fwd{};
    DirectionStats bwd{};
    RunningStats flow_inter_arrival_us{};
    std::uint32_t clamped_inter_arrivals{0};  // Packets older than the previous one in the flow.
    bool closing{false};                      // FINs seen from both sides.
    FlowEnd end{FlowEnd::end_of_capture};
};

struct FlowConfig {
    std::int64_t idle_timeout_ns{120'000'000'000};
    std::int64_t active_timeout_ns{1'800'000'000'000};
    std::size_t max_flows{1'000'000};
};

struct FlowTableStats {
    std::uint64_t packets_assigned{0};
    std::uint64_t packets_not_assigned{0};  // Not decoded, or non-first fragments without ports.
    std::uint64_t flows_emitted{0};
    std::uint64_t flows_evicted{0};
};

// Aggregates decoded packets into bidirectional flows. Completed flows are passed to the sink in
// completion order. Memory is bounded by `max_flows`: when full, the least recently active flow
// is emitted with FlowEnd::evicted.
class FlowTable {
public:
    using Sink = std::function<void(const Flow&)>;

    FlowTable(FlowConfig config, Sink sink);

    void add(const DecodedPacket& packet, std::int64_t timestamp_ns);
    // Emits every remaining flow with FlowEnd::end_of_capture.
    void flush();

    [[nodiscard]] std::size_t active() const noexcept { return index_.size(); }
    [[nodiscard]] const FlowTableStats& stats() const noexcept { return stats_; }

private:
    using Order = std::list<std::pair<FlowKey, Flow>>;

    void expire_idle(std::int64_t now_ns);
    void emit(Order::iterator it, FlowEnd end);

    FlowConfig config_;
    Sink sink_;
    // Least recently active flow first; every packet moves its flow to the back.
    Order order_;
    std::unordered_map<FlowKey, Order::iterator, FlowKeyHash> index_;
    // Expiry follows the latest timestamp seen, so a record that goes back in time cannot expire
    // flows early.
    std::int64_t clock_ns_{0};
    FlowTableStats stats_{};
};

}  // namespace sentinel
