#ifndef PROTOCOL_FRAME_CODEC_H
#define PROTOCOL_FRAME_CODEC_H

#include <array>
#include <cstdint>
#include <vector>

#include "infra/result.h"
#include "protocol/message_type.h"

namespace protocol
{

/// Wire formats:
///
///   outer wire:  [u8 version][u32 length][ciphertext]
///   inner plain: [u8 type][u8 transfer_id[16]][payload]
///
/// `ciphertext` is a Noise transport message (AEAD ciphertext plus a
/// 16-byte tag). The nonce counter is internal to CipherState and is
/// never on the wire.
///
/// Pure structure: splits and joins fields. No crypto, no I/O.
class FrameCodec
{
  public:
    static constexpr std::uint8_t kVersion = 1;
    static constexpr std::size_t kTransferIdSize = 16;

    /// Noise transport messages are limited to 65535 bytes
    static constexpr std::size_t kMaxNoiseMessageSize = 65535;

    using TransferId = std::array<std::uint8_t, kTransferIdSize>;

    struct Frame
    {
        MessageType type;
        TransferId transfer_id;
        std::vector<std::uint8_t> payload;

        bool operator==(const Frame&) const = default;
    };

    // ---- Inner plaintext (input/output of CipherState) ----

    /// @return [type][transfer_id][payload].
    static infra::Result<std::vector<std::uint8_t>> encode_plain(const Frame& frame);

    /// @return The decoded frame, or an Error on a short buffer or an
    ///         unknown message type.
    static infra::Result<Frame> decode_plain(const std::vector<std::uint8_t>& plain);

    // ---- Outer wire (around the Noise transport message) ----

    /// @param ciphertext A Noise transport message (ciphertext || tag).
    /// @return [version][length][ciphertext], or an Error if the
    ///         ciphertext exceeds kMaxNoiseMessageSize.
    static infra::Result<std::vector<std::uint8_t>> encode_wire(const std::vector<std::uint8_t>& ciphertext);

    /// @return The ciphertext, or an Error for an unknown version, a
    ///         wrong length, or an oversized message.
    static infra::Result<std::vector<std::uint8_t>> decode_wire(const std::vector<std::uint8_t>& bytes);
};

} // namespace protocol

#endif
