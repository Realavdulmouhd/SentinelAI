#include <sentinel/byte_reader.hpp>

#include <array>
#include <catch2/catch_test_macros.hpp>
#include <cstdint>

using sentinel::ByteReader;

namespace {
constexpr std::array<std::uint8_t, 7> kBytes{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde};
}

TEST_CASE("reads big-endian integers in sequence") {
    ByteReader reader{kBytes};
    CHECK(reader.u8() == 0x12);
    CHECK(reader.u16be() == 0x3456);
    CHECK(reader.u32be() == 0x789abcdeU);
    CHECK(reader.remaining() == 0);
    CHECK(reader.offset() == kBytes.size());
}

TEST_CASE("a short read fails without moving the position") {
    ByteReader reader{std::span{kBytes}.first(3)};
    REQUIRE(reader.u8() == 0x12);

    CHECK_FALSE(reader.u32be().has_value());
    CHECK(reader.offset() == 1);

    CHECK_FALSE(reader.bytes(3).has_value());
    CHECK_FALSE(reader.skip(3));
    CHECK(reader.offset() == 1);

    CHECK(reader.u16be() == 0x3456);
    CHECK_FALSE(reader.u8().has_value());
}

TEST_CASE("empty input rejects every read") {
    ByteReader reader{std::span<const std::uint8_t>{}};
    CHECK_FALSE(reader.u8().has_value());
    CHECK_FALSE(reader.u16be().has_value());
    CHECK_FALSE(reader.u32be().has_value());
    CHECK(reader.bytes(0).has_value());
    CHECK(reader.skip(0));
    CHECK(reader.rest().empty());
}

TEST_CASE("bytes returns a view into the original buffer") {
    ByteReader reader{kBytes};
    REQUIRE(reader.skip(2));
    const auto view = reader.bytes(3);
    REQUIRE(view.has_value());
    CHECK(view->data() == kBytes.data() + 2);
    CHECK(view->size() == 3);
    CHECK(reader.rest().size() == 2);
}

TEST_CASE("a count larger than any buffer is rejected") {
    ByteReader reader{kBytes};
    CHECK_FALSE(reader.bytes(SIZE_MAX).has_value());
    CHECK_FALSE(reader.skip(SIZE_MAX));
    CHECK(reader.offset() == 0);
}

TEST_CASE("usable in constant expressions") {
    constexpr auto value = [] {
        ByteReader reader{kBytes};
        return reader.u16be().value_or(0);
    }();
    STATIC_REQUIRE(value == 0x1234);
}
