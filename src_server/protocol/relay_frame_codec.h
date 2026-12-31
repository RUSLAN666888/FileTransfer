#ifndef PROTOCOL_RELAY_FRAME_CODEC_H
#define PROTOCOL_RELAY_FRAME_CODEC_H

#include <cstdint>
#include <vector>

#include "domain/value/relay_message_type.h"
#include "infra/result.h"

namespace protocol
{

/// Relay wire format:
///
///   [u8 version][u8 type][u32 length][payload]
///
/// - `version` — protocol version (currently 1).
/// - `type`    — RelayMessageType.
/// - `length`  — payload length in bytes, big-endian.
/// - `payload` — type-specific, opaque to the codec.
///
/// TLS protects this hop; there is no Noise layer here.
///
/// Pure structure: splits and joins fields.
class RelayFrameCodec
{
  public:
    static constexpr std::uint8_t kVersion = 1;

    /// Header is version(1) + type(1) + length(4).
    static constexpr std::size_t kHeaderSize = 6;

    /// Maximum payload for control frames.
    static constexpr std::size_t kMaxControlPayload = 4096;

    /// Maximum payload for relay data frames.
    static constexpr std::size_t kMaxDataPayload = 1u << 20; // 1 MiB

    struct Frame
    {
        domain::RelayMessageType type;
        std::vector<std::uint8_t> payload;

        bool operator==(const Frame&) const = default;
    };

    /// @return [version][type][length][payload], or an Error if `frame.type`
    ///         is unknown or `frame.payload` exceeds the limit for its
    ///         type class.
    static infra::Result<std::vector<std::uint8_t>> encode(const Frame& frame);

    /// @return The decoded frame, or an Error for an unknown version,
    ///         an unknown message type, a length over the limit for the
    ///         type class, or a buffer that does not contain exactly one
    ///         complete frame.
    static infra::Result<Frame> decode(const std::vector<std::uint8_t>& bytes);
};

} // namespace protocol

#endif
