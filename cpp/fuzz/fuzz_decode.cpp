#include <sentinel/decode.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

// The first input byte sets how many bytes the frame lost to the snap length, so the fuzzer
// explores wire lengths larger than the captured buffer.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    const std::size_t lost = data[0];
    const std::span<const std::uint8_t> captured{data + 1, size - 1};
    const std::size_t wire_length = captured.size() + lost;

    const sentinel::DecodedPacket packet = sentinel::decode_ethernet(captured, wire_length);

    // Lengths derived from header fields must never exceed the frame they came from.
    if (packet.status == sentinel::DecodeStatus::ok) {
        if (packet.ip_length > wire_length || packet.payload_length > packet.ip_length) {
            __builtin_trap();
        }
        if (packet.reason != sentinel::DecodeReason::none) {
            __builtin_trap();
        }
    } else if (packet.reason == sentinel::DecodeReason::none) {
        __builtin_trap();
    }
    return 0;
}
