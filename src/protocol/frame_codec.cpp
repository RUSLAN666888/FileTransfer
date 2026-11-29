#include "protocol/frame_codec.h"

#include <cstring>

namespace protocol
{

namespace
{

constexpr std::size_t kWireHeaderSize = 1 + 4; // version + length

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

infra::Result<std::vector<std::uint8_t>> FrameCodec::encode_plain(const Frame& frame)
{
    std::vector<std::uint8_t> out;
    out.reserve(1 + kTransferIdSize + frame.payload.size());

    out.push_back(message_type_to_wire(frame.type));
    out.insert(out.end(), frame.transfer_id.begin(), frame.transfer_id.end());
    out.insert(out.end(), frame.payload.begin(), frame.payload.end());

    return out;
}

infra::Result<FrameCodec::Frame> FrameCodec::decode_plain(const std::vector<std::uint8_t>& plain)
{
    if (plain.size() < 1 + kTransferIdSize)
    {
        return infra::Error{"plain frame too short"};
    }

    const auto type = message_type_from_wire(plain[0]);
    if (!type)
    {
        return infra::Error{"unknown message type"};
    }

    Frame frame{};
    frame.type = *type;
    std::memcpy(frame.transfer_id.data(), &plain[1], kTransferIdSize);
    frame.payload.assign(plain.begin() + static_cast<std::ptrdiff_t>(1 + kTransferIdSize), plain.end());

    return frame;
}

infra::Result<std::vector<std::uint8_t>> FrameCodec::encode_wire(const std::vector<std::uint8_t>& ciphertext)
{
    if (ciphertext.size() > kMaxNoiseMessageSize)
    {
        return infra::Error{"Noise message exceeds 65535 bytes"};
    }

    std::vector<std::uint8_t> out;
    out.resize(kWireHeaderSize + ciphertext.size());

    out[0] = kVersion;
    write_u32_le(&out[1], static_cast<std::uint32_t>(ciphertext.size()));
    std::memcpy(&out[kWireHeaderSize], ciphertext.data(), ciphertext.size());

    return out;
}

infra::Result<std::vector<std::uint8_t>> FrameCodec::decode_wire(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.size() < kWireHeaderSize)
    {
        return infra::Error{"wire frame too short"};
    }
    if (bytes[0] != kVersion)
    {
        return infra::Error{"unknown protocol version"};
    }

    const std::uint32_t length = read_u32_le(&bytes[1]);
    if (bytes.size() != kWireHeaderSize + length)
    {
        return infra::Error{"wire frame length mismatch"};
    }
    if (length > kMaxNoiseMessageSize)
    {
        return infra::Error{"Noise message exceeds 65535 bytes"};
    }

    return std::vector<std::uint8_t>(bytes.begin() + static_cast<std::ptrdiff_t>(kWireHeaderSize), bytes.end());
}
} // namespace protocol
