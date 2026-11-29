#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace sentinel {

// Sequential reader over untrusted packet bytes. Every read checks the remaining length first;
// a failed read returns std::nullopt or false and leaves the position unchanged, so callers can
// report how far decoding got. All multi-byte reads use network byte order (big-endian).
class ByteReader {
public:
    constexpr explicit ByteReader(std::span<const std::uint8_t> data) noexcept : data_{data} {}

    [[nodiscard]] constexpr std::size_t offset() const noexcept { return pos_; }
    [[nodiscard]] constexpr std::size_t remaining() const noexcept { return data_.size() - pos_; }

    [[nodiscard]] constexpr std::span<const std::uint8_t> rest() const noexcept {
        return data_.subspan(pos_);
    }

    [[nodiscard]] constexpr std::optional<std::uint8_t> u8() noexcept {
        if (remaining() < 1) {
            return std::nullopt;
        }
        return data_[pos_++];
    }

    [[nodiscard]] constexpr std::optional<std::uint16_t> u16be() noexcept {
        if (remaining() < 2) {
            return std::nullopt;
        }
        const auto value = static_cast<std::uint16_t>((unsigned{data_[pos_]} << 8U) |
                                                      unsigned{data_[pos_ + 1]});
        pos_ += 2;
        return value;
    }

    [[nodiscard]] constexpr std::optional<std::uint32_t> u32be() noexcept {
        if (remaining() < 4) {
            return std::nullopt;
        }
        const std::uint32_t value = (std::uint32_t{data_[pos_]} << 24U) |
                                    (std::uint32_t{data_[pos_ + 1]} << 16U) |
                                    (std::uint32_t{data_[pos_ + 2]} << 8U) |
                                    std::uint32_t{data_[pos_ + 3]};
        pos_ += 4;
        return value;
    }

    [[nodiscard]] constexpr std::optional<std::span<const std::uint8_t>> bytes(
        std::size_t count) noexcept {
        if (remaining() < count) {
            return std::nullopt;
        }
        const auto view = data_.subspan(pos_, count);
        pos_ += count;
        return view;
    }

    [[nodiscard]] constexpr bool skip(std::size_t count) noexcept {
        if (remaining() < count) {
            return false;
        }
        pos_ += count;
        return true;
    }

private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_{0};
};

}  // namespace sentinel
