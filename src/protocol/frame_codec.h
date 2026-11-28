#ifndef PROTOCOL_FRAME_CODEC_H
#define PROTOCOL_FRAME_CODEC_H

#include <array>
#include <cstdint>
#include <vector>

#include "infra/result.h"
#include "protocol/message_type.h"

namespace protocol
{

/// Wire layout (PROTOCOL.md, "Framing"):
///   [u8 version][u32 length][u8 type][u8 transfer_id[16]]
///   [u8 nonce[24]][payload][tag[16]]
///
/// Pure structure: splits and joins fields. No crypto, no I/O. The
/// nonce and tag are opaque byte arrays here; their meaning is the
/// caller's (NoiseSession).
class FrameCodec
{
  public:
    static constexpr std::uint8_t kVersion = 1;
    static constexpr std::size_t kTransferIdSize = 16;
    static constexpr std::size_t kNonceSize = 24;
    static constexpr std::size_t kTagSize = 16;
    static constexpr std::size_t kHeaderSize = 1 + 4 + 1 + kTransferIdSize + kNonceSize;

    using TransferId = std::array<std::uint8_t, kTransferIdSize>;
    using Nonce = std::array<std::uint8_t, kNonceSize>;
    using Tag = std::array<std::uint8_t, kTagSize>;

    struct Frame
    {
        MessageType type;
        TransferId transfer_id;
        Nonce nonce;
        std::vector<std::uint8_t> payload;
        Tag tag;

        bool operator==(const Frame&) const = default;
    };

    /// @return The framed bytes, or an Error if the payload or the
    ///         resulting length does not fit the u32 length field.
    static infra::Result<std::vector<std::uint8_t>> encode(const Frame& frame);

    /// @return The decoded frame, or an Error for an unknown version,
    ///         a wrong length, or a frame shorter than the minimum.
    static infra::Result<Frame> decode(const std::vector<std::uint8_t>& bytes);
};

} // namespace protocol

#endif
