#include "protocol/frame_codec.h"

#include <cstring>

namespace protocol
{

namespace
{

// Little-endian helpers. Wire format is explicitly LE (PROTOCOL.md).
void write_u32_le(std::uint8_t* out, std::uint32_t v)
{
    out[0] = static_cast<std::uint8_t>(v);
    out[1] = static_cast<std::uint8_t>(v >> 8);
    out[2] = static_cast<std::uint8_t>(v >> 16);
    out[3] = static_cast<std::uint8_t>(v >> 24);
}

std::uint32_t read_u32_le(const std::uint8_t* in)
{
    return static_cast<std::uint32_t>(in[0]) | (static_cast<std::uint32_t>(in[1]) << 8) | (static_cast<std::uint32_t>(in[2]) << 16) | (static_cast<std::uint32_t>(in[3]) << 24);
}

} // namespace

infra::Result<std::vector<std::uint8_t>> FrameCodec::encode(const Frame& frame)
{
    // length = everything after the length field: type + transfer_id +
    //          nonce + payload + tag.
    const std::size_t length_after = 1 + kTransferIdSize + kNonceSize + frame.payload.size() + kTagSize;

    std::vector<std::uint8_t> out;
    out.resize(kHeaderSize + frame.payload.size() + kTagSize);

    std::size_t i = 0;
    out[i++] = kVersion;
    write_u32_le(&out[i], static_cast<std::uint32_t>(length_after));
    i += 4;
    out[i++] = message_type_to_wire(frame.type);
    std::memcpy(&out[i], frame.transfer_id.data(), kTransferIdSize);
    i += kTransferIdSize;
    std::memcpy(&out[i], frame.nonce.data(), kNonceSize);
    i += kNonceSize;
    std::memcpy(&out[i], frame.payload.data(), frame.payload.size());
    i += frame.payload.size();
    std::memcpy(&out[i], frame.tag.data(), kTagSize);

    return out;
}

infra::Result<FrameCodec::Frame> FrameCodec::decode(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.size() < kHeaderSize + kTagSize)
    {
        return infra::Error{"frame too short"};
    }
    if (bytes[0] != kVersion)
    {
        return infra::Error{"unknown protocol version"};
    }

    const std::uint32_t length_after = read_u32_le(&bytes[1]);
    if (bytes.size() != 1 + 4 + length_after)
    {
        return infra::Error{"frame length mismatch"};
    }
    if (length_after < 1 + kTransferIdSize + kNonceSize + kTagSize)
    {
        return infra::Error{"frame length too small"};
    }

    const auto type = message_type_from_wire(bytes[5]);
    if (!type)
    {
        return infra::Error{"unknown message type"};
    }

    Frame frame{};
    frame.type = *type;

    std::size_t i = 6;
    std::memcpy(frame.transfer_id.data(), &bytes[i], kTransferIdSize);
    i += kTransferIdSize;
    std::memcpy(frame.nonce.data(), &bytes[i], kNonceSize);
    i += kNonceSize;

    const std::size_t payload_len = length_after - (1 + kTransferIdSize + kNonceSize + kTagSize);
    frame.payload.assign(bytes.begin() + static_cast<std::ptrdiff_t>(i), bytes.begin() + static_cast<std::ptrdiff_t>(i + payload_len));
    i += payload_len;

    std::memcpy(frame.tag.data(), &bytes[i], kTagSize);

    return frame;
}

} // namespace protocol
