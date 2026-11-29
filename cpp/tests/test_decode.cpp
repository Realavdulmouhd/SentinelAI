#include "packet_builder.hpp"

#include <sentinel/decode.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

using namespace sentinel;
using namespace sentinel::test;

namespace {

constexpr std::uint16_t kIpv4 = 0x0800;
constexpr std::uint16_t kIpv6 = 0x86DD;
constexpr std::uint8_t kSyn = 0x02;
constexpr std::uint8_t kAckPsh = 0x18;

DecodedPacket decode(const Bytes& frame) { return decode_ethernet(frame, frame.size()); }

void require_status(const DecodedPacket& packet, DecodeStatus status, DecodeReason reason) {
    INFO("status=" << to_string(packet.status) << " reason=" << to_string(packet.reason));
    REQUIRE(packet.status == status);
    REQUIRE(packet.reason == reason);
}

}  // namespace

TEST_CASE("IPv4 TCP header fields") {
    const auto packet = decode(ethernet(kIpv4, ipv4({}, tcp(49152, 443, kSyn))));
    require_status(packet, DecodeStatus::ok, DecodeReason::none);
    CHECK(packet.network == NetworkProtocol::ipv4);
    CHECK(packet.protocol == kProtoTcp);
    CHECK(packet.src.bytes[0] == 192);
    CHECK(packet.src.bytes[3] == 1);
    CHECK(packet.dst.bytes[2] == 100);
    CHECK(packet.src.bytes[4] == 0);
    CHECK(packet.ttl == 64);
    CHECK(packet.ip_length == 40);
    CHECK(packet.has_transport);
    CHECK(packet.src_port == 49152);
    CHECK(packet.dst_port == 443);
    CHECK(packet.tcp_flags == kSyn);
    CHECK(packet.tcp_seq == 1000);
    CHECK(packet.tcp_ack == 2000);
    CHECK(packet.tcp_window == 65535);
    CHECK(packet.payload_length == 0);
    CHECK_FALSE(packet.is_fragment);
}

TEST_CASE("TCP payload length excludes options") {
    const auto packet = decode(ethernet(kIpv4, ipv4({}, tcp(1, 2, kAckPsh, 100, 8))));
    require_status(packet, DecodeStatus::ok, DecodeReason::none);
    CHECK(packet.payload_length == 100);
}

TEST_CASE("IPv4 options are skipped") {
    const auto packet = decode(ethernet(kIpv4, ipv4({.ihl = 7}, tcp(80, 8080, kSyn))));
    require_status(packet, DecodeStatus::ok, DecodeReason::none);
    CHECK(packet.src_port == 80);
    CHECK(packet.dst_port == 8080);
}

TEST_CASE("Ethernet padding does not count as payload") {
    auto frame = ethernet(kIpv4, ipv4({.protocol = kProtoUdp}, udp(53, 53, 0)));
    frame.resize(60, 0);  // Minimum Ethernet frame without FCS.
    const auto packet = decode(frame);
    require_status(packet, DecodeStatus::ok, DecodeReason::none);
    CHECK(packet.ip_length == 28);
    CHECK(packet.payload_length == 0);
}

TEST_CASE("payload length survives a short snap length") {
    const auto frame = ethernet(kIpv4, ipv4({}, tcp(1, 2, kAckPsh, 1460)));
    const std::span<const std::uint8_t> captured{frame.data(), 54};
    const auto packet = decode_ethernet(captured, frame.size());
    require_status(packet, DecodeStatus::ok, DecodeReason::none);
    CHECK(packet.payload_length == 1460);
}

TEST_CASE("every truncation of a valid frame is reported as truncated") {
    const auto frame = GENERATE(
        ethernet(kIpv4, ipv4({.ihl = 6}, tcp(1, 2, kSyn, 0, 6)), {10, 20}),
        ethernet(kIpv4, ipv4({.protocol = kProtoUdp}, udp(1, 2, 0))),
        ethernet(kIpv4, ipv4({.protocol = kProtoIcmp}, icmp(8, 0))),
        ethernet(kIpv6, ipv6(0, [] {
                     auto chain = ipv6_option_header(44, 1);
                     append(chain, ipv6_fragment_header(kProtoTcp, 0, true, 7));
                     append(chain, tcp(1, 2, kSyn));
                     return chain;
                 }())));
    for (std::size_t length = 0; length < frame.size(); ++length) {
        const auto packet = decode_ethernet({frame.data(), length}, frame.size());
        INFO("prefix length " << length << ", reason " << to_string(packet.reason));
        CHECK(packet.status == DecodeStatus::truncated);
    }
    CHECK(decode(frame).status == DecodeStatus::ok);
}

TEST_CASE("captured length larger than wire length is rejected") {
    const auto frame = ethernet(kIpv4, ipv4({}, tcp(1, 2, kSyn)));
    require_status(decode_ethernet(frame, frame.size() - 1), DecodeStatus::malformed,
                   DecodeReason::capture_exceeds_wire_length);
}

TEST_CASE("VLAN tags") {
    SECTION("single and stacked tags are recorded") {
        const auto packet = decode(ethernet(kIpv4, ipv4({}, tcp(1, 2, kSyn)), {0x2064, 300}));
        require_status(packet, DecodeStatus::ok, DecodeReason::none);
        CHECK(packet.vlan_count == 2);
        CHECK(packet.vlan_ids[0] == 100);  // Priority bits masked off.
        CHECK(packet.vlan_ids[1] == 300);
        CHECK(packet.ethertype == kIpv4);
    }
    SECTION("a third tag is unsupported") {
        const auto packet = decode(ethernet(kIpv4, ipv4({}, tcp(1, 2, kSyn)), {1, 2, 3}));
        require_status(packet, DecodeStatus::unsupported, DecodeReason::vlan_depth_exceeded);
    }
}

TEST_CASE("non-IP frames are unsupported") {
    const auto ethertype = GENERATE(std::uint16_t{0x0806}, std::uint16_t{0x0040});  // ARP, 802.3
    require_status(decode(ethernet(ethertype, Bytes(46, 0))), DecodeStatus::unsupported,
                   DecodeReason::ethertype_unsupported);
}

TEST_CASE("IPv4 header contradictions are malformed") {
    SECTION("version") {
        require_status(decode(ethernet(kIpv4, ipv4({.version = 6}, tcp(1, 2, kSyn)))),
                       DecodeStatus::malformed, DecodeReason::ipv4_bad_version);
    }
    SECTION("header length below 20 bytes") {
        require_status(decode(ethernet(kIpv4, ipv4({.ihl = 4}, tcp(1, 2, kSyn)))),
                       DecodeStatus::malformed, DecodeReason::ipv4_bad_header_length);
    }
    SECTION("total length below header length") {
        require_status(decode(ethernet(kIpv4, ipv4({.total_length = 19}, tcp(1, 2, kSyn)))),
                       DecodeStatus::malformed, DecodeReason::ipv4_bad_total_length);
    }
    SECTION("total length beyond the frame") {
        require_status(decode(ethernet(kIpv4, ipv4({.total_length = 41}, tcp(1, 2, kSyn)))),
                       DecodeStatus::malformed, DecodeReason::ipv4_bad_total_length);
    }
}

TEST_CASE("IPv4 fragments") {
    SECTION("first fragment carries the transport header") {
        const auto packet =
            decode(ethernet(kIpv4, ipv4({.flags_offset = 0x2000}, tcp(1, 2, kSyn, 40))));
        require_status(packet, DecodeStatus::ok, DecodeReason::none);
        CHECK(packet.is_fragment);
        CHECK(packet.is_first_fragment);
        CHECK(packet.has_transport);
        CHECK(packet.fragment_id == 0x1234);
    }
    SECTION("non-first fragment has no transport header") {
        const auto packet = decode(ethernet(kIpv4, ipv4({.flags_offset = 185}, Bytes(64, 0))));
        require_status(packet, DecodeStatus::ok, DecodeReason::none);
        CHECK(packet.is_fragment);
        CHECK_FALSE(packet.is_first_fragment);
        CHECK_FALSE(packet.has_transport);
        CHECK(packet.src_port == 0);
    }
    SECTION("first fragment too short for a TCP header") {
        Bytes partial = tcp(1, 2, kSyn);
        partial.resize(8);
        require_status(decode(ethernet(kIpv4, ipv4({.flags_offset = 0x2000}, partial))),
                       DecodeStatus::malformed, DecodeReason::tiny_fragment);
    }
    SECTION("UDP length may exceed a first fragment") {
        const auto packet = decode(ethernet(
            kIpv4, ipv4({.protocol = kProtoUdp, .flags_offset = 0x2000}, udp(1, 2, 16, 1480))));
        require_status(packet, DecodeStatus::ok, DecodeReason::none);
        CHECK(packet.payload_length == 16);
    }
}

TEST_CASE("TCP data offset") {
    SECTION("below five words") {
        require_status(decode(ethernet(kIpv4, ipv4({}, tcp(1, 2, kSyn, 0, 4)))),
                       DecodeStatus::malformed, DecodeReason::tcp_bad_data_offset);
    }
    SECTION("beyond the IP payload") {
        Bytes segment = tcp(1, 2, kSyn);
        segment[12] = 0xF0;  // 60-byte header in a 20-byte segment
        require_status(decode(ethernet(kIpv4, ipv4({}, segment))), DecodeStatus::malformed,
                       DecodeReason::tcp_bad_data_offset);
    }
}

TEST_CASE("UDP length field") {
    SECTION("below the header size") {
        require_status(
            decode(ethernet(kIpv4, ipv4({.protocol = kProtoUdp}, udp(1, 2, 4, 7)))),
            DecodeStatus::malformed, DecodeReason::udp_bad_length);
    }
    SECTION("beyond an unfragmented datagram") {
        require_status(
            decode(ethernet(kIpv4, ipv4({.protocol = kProtoUdp}, udp(1, 2, 4, 13)))),
            DecodeStatus::malformed, DecodeReason::udp_bad_length);
    }
    SECTION("shorter than the IP payload") {
        const auto packet =
            decode(ethernet(kIpv4, ipv4({.protocol = kProtoUdp}, udp(1, 2, 10, 12))));
        require_status(packet, DecodeStatus::ok, DecodeReason::none);
        CHECK(packet.payload_length == 4);
    }
}

TEST_CASE("ICMP type and code") {
    const auto packet = decode(ethernet(kIpv4, ipv4({.protocol = kProtoIcmp}, icmp(8, 0, 56))));
    require_status(packet, DecodeStatus::ok, DecodeReason::none);
    CHECK(packet.has_transport);
    CHECK(packet.icmp_type == 8);
    CHECK(packet.icmp_code == 0);
    CHECK(packet.payload_length == 56);
}

TEST_CASE("IPv6 TCP") {
    const auto packet = decode(ethernet(kIpv6, ipv6(kProtoTcp, tcp(5000, 22, kSyn, 12))));
    require_status(packet, DecodeStatus::ok, DecodeReason::none);
    CHECK(packet.network == NetworkProtocol::ipv6);
    CHECK(packet.src.bytes[0] == 0x20);
    CHECK(packet.dst.bytes[15] == 2);
    CHECK(packet.ip_length == 72);
    CHECK(packet.dst_port == 22);
    CHECK(packet.payload_length == 12);
}

TEST_CASE("IPv6 extension headers") {
    SECTION("Hop-by-Hop and Destination Options before UDP") {
        Bytes chain = ipv6_option_header(60);
        append(chain, ipv6_option_header(kProtoUdp, 1));
        append(chain, udp(546, 547, 10));
        const auto packet = decode(ethernet(kIpv6, ipv6(0, chain)));
        require_status(packet, DecodeStatus::ok, DecodeReason::none);
        CHECK(packet.protocol == kProtoUdp);
        CHECK(packet.dst_port == 547);
        CHECK(packet.payload_length == 10);
    }
    SECTION("non-first fragment") {
        Bytes chain = ipv6_fragment_header(kProtoUdp, 100, false, 0xCAFE);
        append(chain, Bytes(32, 0));
        const auto packet = decode(ethernet(kIpv6, ipv6(44, chain)));
        require_status(packet, DecodeStatus::ok, DecodeReason::none);
        CHECK(packet.is_fragment);
        CHECK_FALSE(packet.has_transport);
        CHECK(packet.fragment_id == 0xCAFE);
    }
    SECTION("atomic fragment is treated as unfragmented") {
        Bytes chain = ipv6_fragment_header(kProtoTcp, 0, false, 1);
        append(chain, tcp(1, 2, kSyn));
        const auto packet = decode(ethernet(kIpv6, ipv6(44, chain)));
        require_status(packet, DecodeStatus::ok, DecodeReason::none);
        CHECK_FALSE(packet.is_fragment);
        CHECK(packet.has_transport);
    }
    SECTION("chain longer than the limit") {
        Bytes chain;
        for (std::size_t i = 0; i < kMaxIpv6ExtensionHeaders + 1; ++i) {
            append(chain, ipv6_option_header(60));
        }
        append(chain, tcp(1, 2, kSyn));
        require_status(decode(ethernet(kIpv6, ipv6(60, chain))), DecodeStatus::unsupported,
                       DecodeReason::ipv6_extension_chain_too_long);
    }
    SECTION("header longer than the payload length") {
        Bytes chain = ipv6_option_header(kProtoTcp, 3);
        chain.resize(8);
        require_status(decode(ethernet(kIpv6, ipv6(60, chain))), DecodeStatus::malformed,
                       DecodeReason::ipv6_extension_malformed);
    }
    SECTION("jumbogram") {
        require_status(decode(ethernet(kIpv6, ipv6(0, ipv6_option_header(kProtoTcp), 0))),
                       DecodeStatus::unsupported, DecodeReason::ipv6_jumbogram);
    }
}

TEST_CASE("IPv6 header contradictions are malformed") {
    SECTION("version") {
        require_status(decode(ethernet(kIpv6, ipv6(kProtoTcp, tcp(1, 2, kSyn), std::nullopt, 4))),
                       DecodeStatus::malformed, DecodeReason::ipv6_bad_version);
    }
    SECTION("payload length beyond the frame") {
        require_status(decode(ethernet(kIpv6, ipv6(kProtoTcp, tcp(1, 2, kSyn), 21))),
                       DecodeStatus::malformed, DecodeReason::ipv6_bad_payload_length);
    }
}

TEST_CASE("ICMP is only decoded for the matching IP version") {
    const auto v6 = decode(ethernet(kIpv6, ipv6(kProtoIcmpV6, icmp(128, 0, 8))));
    require_status(v6, DecodeStatus::ok, DecodeReason::none);
    CHECK(v6.has_transport);
    CHECK(v6.icmp_type == 128);

    const auto mismatched = decode(ethernet(kIpv6, ipv6(kProtoIcmp, icmp(8, 0))));
    require_status(mismatched, DecodeStatus::ok, DecodeReason::none);
    CHECK_FALSE(mismatched.has_transport);
}

TEST_CASE("every status and reason has a name") {
    for (auto value = std::uint8_t{0}; value <= static_cast<std::uint8_t>(DecodeStatus::unsupported);
         ++value) {
        CHECK(to_string(static_cast<DecodeStatus>(value)) != "invalid");
    }
    for (auto value = std::uint8_t{0}; value <= static_cast<std::uint8_t>(DecodeReason::icmp_truncated);
         ++value) {
        CHECK(to_string(static_cast<DecodeReason>(value)) != "invalid");
    }
}
