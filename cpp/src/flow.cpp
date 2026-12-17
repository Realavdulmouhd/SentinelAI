#include <sentinel/flow.hpp>

#include <algorithm>
#include <cmath>
#include <tuple>
#include <utility>

namespace sentinel {
namespace {

constexpr std::uint8_t kFin = 0x01;
constexpr std::uint8_t kSyn = 0x02;
constexpr std::uint8_t kRst = 0x04;
constexpr std::uint8_t kPsh = 0x08;
constexpr std::uint8_t kAck = 0x10;
constexpr std::uint8_t kUrg = 0x20;

bool endpoint_less(const IpAddress& addr_a, std::uint16_t port_a, const IpAddress& addr_b,
                   std::uint16_t port_b) {
    return std::tie(addr_a.bytes, port_a) < std::tie(addr_b.bytes, port_b);
}

FlowKey make_key(const DecodedPacket& p) {
    FlowKey key;
    key.protocol = p.protocol;
    key.network = p.network;
    if (endpoint_less(p.dst, p.dst_port, p.src, p.src_port)) {
        key.a = p.dst;
        key.port_a = p.dst_port;
        key.b = p.src;
        key.port_b = p.src_port;
    } else {
        key.a = p.src;
        key.port_a = p.src_port;
        key.b = p.dst;
        key.port_b = p.dst_port;
    }
    return key;
}

void update_direction(DirectionStats& d, const DecodedPacket& p, std::int64_t ts) {
    if (d.packets > 0) {
        d.inter_arrival_us.add(static_cast<double>(std::max<std::int64_t>(ts - d.last_ns, 0)) /
                               1000.0);
    }
    d.last_ns = std::max(d.last_ns, ts);
    ++d.packets;
    d.ip_bytes += p.ip_length;
    d.payload_bytes += p.payload_length;
    d.payload_length.add(static_cast<double>(p.payload_length));
    if (p.protocol == kProtoTcp && p.has_transport) {
        if (!d.window_seen) {
            d.initial_window = p.tcp_window;
            d.window_seen = true;
        }
        d.fin += (p.tcp_flags & kFin) != 0 ? 1U : 0U;
        d.syn += (p.tcp_flags & kSyn) != 0 ? 1U : 0U;
        d.rst += (p.tcp_flags & kRst) != 0 ? 1U : 0U;
        d.psh += (p.tcp_flags & kPsh) != 0 ? 1U : 0U;
        d.ack += (p.tcp_flags & kAck) != 0 ? 1U : 0U;
        d.urg += (p.tcp_flags & kUrg) != 0 ? 1U : 0U;
    }
}

}  // namespace

void RunningStats::add(double x) noexcept {
    ++count;
    if (count == 1) {
        min = max = x;
    } else {
        min = std::min(min, x);
        max = std::max(max, x);
    }
    const double delta = x - mean;
    mean += delta / static_cast<double>(count);
    m2 += delta * (x - mean);
}

double RunningStats::variance() const noexcept {
    return count < 2 ? 0.0 : m2 / static_cast<double>(count);
}

double RunningStats::stddev() const noexcept { return std::sqrt(variance()); }

std::size_t FlowKeyHash::operator()(const FlowKey& key) const noexcept {
    // FNV-1a over the key fields.
    std::uint64_t h = 14695981039346656037ULL;
    const auto mix = [&h](std::uint8_t byte) {
        h ^= byte;
        h *= 1099511628211ULL;
    };
    for (const auto byte : key.a.bytes) mix(byte);
    for (const auto byte : key.b.bytes) mix(byte);
    mix(static_cast<std::uint8_t>(key.port_a >> 8U));
    mix(static_cast<std::uint8_t>(key.port_a & 0xFFU));
    mix(static_cast<std::uint8_t>(key.port_b >> 8U));
    mix(static_cast<std::uint8_t>(key.port_b & 0xFFU));
    mix(key.protocol);
    mix(static_cast<std::uint8_t>(key.network));
    return static_cast<std::size_t>(h);
}

const char* to_string(FlowEnd end) noexcept {
    switch (end) {
        case FlowEnd::idle_timeout: return "idle_timeout";
        case FlowEnd::active_timeout: return "active_timeout";
        case FlowEnd::tcp_fin: return "tcp_fin";
        case FlowEnd::tcp_rst: return "tcp_rst";
        case FlowEnd::evicted: return "evicted";
        case FlowEnd::end_of_capture: return "end_of_capture";
    }
    return "invalid";
}

FlowTable::FlowTable(FlowConfig config, Sink sink) : config_{config}, sink_{std::move(sink)} {
    if (config_.max_flows == 0) {
        config_.max_flows = 1;
    }
}

void FlowTable::emit(Order::iterator it, FlowEnd end) {
    it->second.end = end;
    sink_(it->second);
    index_.erase(it->first);
    order_.erase(it);
    ++stats_.flows_emitted;
    if (end == FlowEnd::evicted) {
        ++stats_.flows_evicted;
    }
}

void FlowTable::expire_idle(std::int64_t now_ns) {
    while (!order_.empty() && now_ns - order_.front().second.last_ns > config_.idle_timeout_ns) {
        auto front = order_.begin();
        emit(front, front->second.closing ? FlowEnd::tcp_fin : FlowEnd::idle_timeout);
    }
}

void FlowTable::add(const DecodedPacket& packet, std::int64_t timestamp_ns) {
    clock_ns_ = std::max(clock_ns_, timestamp_ns);
    expire_idle(clock_ns_);

    // Non-first fragments carry no ports, so they cannot be matched to a TCP or UDP flow.
    if (packet.status != DecodeStatus::ok || (packet.is_fragment && !packet.is_first_fragment)) {
        ++stats_.packets_not_assigned;
        return;
    }

    const FlowKey key = make_key(packet);
    auto found = index_.find(key);
    if (found != index_.end()) {
        const Flow& existing = found->second->second;
        const bool new_connection = existing.closing && (packet.tcp_flags & (kSyn | kAck)) == kSyn;
        if (new_connection) {
            emit(found->second, FlowEnd::tcp_fin);
            found = index_.end();
        } else if (timestamp_ns - existing.first_ns > config_.active_timeout_ns) {
            emit(found->second, FlowEnd::active_timeout);
            found = index_.end();
        }
    }

    Order::iterator it;
    if (found == index_.end()) {
        if (index_.size() >= config_.max_flows) {
            emit(order_.begin(), FlowEnd::evicted);
        }
        Flow flow;
        flow.src = packet.src;
        flow.dst = packet.dst;
        flow.src_port = packet.src_port;
        flow.dst_port = packet.dst_port;
        flow.protocol = packet.protocol;
        flow.network = packet.network;
        flow.first_ns = timestamp_ns;
        flow.last_ns = timestamp_ns;
        order_.emplace_back(key, flow);
        it = std::prev(order_.end());
        index_.emplace(key, it);
    } else {
        it = found->second;
        order_.splice(order_.end(), order_, it);
    }

    Flow& flow = it->second;
    const bool forward = packet.src == flow.src && packet.src_port == flow.src_port;
    if (flow.fwd.packets + flow.bwd.packets > 0) {
        const std::int64_t gap = timestamp_ns - flow.last_ns;
        if (gap < 0) {
            ++flow.clamped_inter_arrivals;
        }
        flow.flow_inter_arrival_us.add(static_cast<double>(std::max<std::int64_t>(gap, 0)) / 1000.0);
    }
    flow.last_ns = std::max(flow.last_ns, timestamp_ns);
    update_direction(forward ? flow.fwd : flow.bwd, packet, timestamp_ns);
    ++stats_.packets_assigned;

    if (flow.protocol == kProtoTcp) {
        // A reset ends the connection at once. After FINs from both sides the flow stays open
        // to absorb the final acknowledgements, and ends when it goes idle or a new SYN reuses
        // the ports. CICFlowMeter instead starts new flows from such trailing packets, which
        // Engelen et al. (2021) identify as spurious flows in CIC-IDS2017.
        if ((packet.tcp_flags & kRst) != 0) {
            emit(it, FlowEnd::tcp_rst);
        } else if (flow.fwd.fin > 0 && flow.bwd.fin > 0) {
            flow.closing = true;
        }
    }
}

void FlowTable::flush() {
    while (!order_.empty()) {
        emit(order_.begin(), FlowEnd::end_of_capture);
    }
}

}  // namespace sentinel
