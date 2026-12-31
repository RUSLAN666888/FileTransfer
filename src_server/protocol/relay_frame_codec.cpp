#include "protocol/relay_frame_codec.h"

#include <cstring>

namespace protocol
{

namespace
{

void write_u32_be(std::uint8_t* out, std::uint32_t v)
{
    out[0] = static_cast<std::uint8_t>(v >> 24);
    out[1] = static_cast<std::uint8_t>(v >> 16);
    out[2] = static_cast<std::uint8_t>(v >> 8);
    out[3] = static_cast<std::uint8_t>(v);
}

std::uint32_t read_u32_be(const std::uint8_t* in)
{
    return (static_cast<std::uint32_t>(in[0]) << 24) | (static_cast<std::uint32_t>(in[1]) << 16) | (static_cast<std::uint32_t>(in[2]) << 8) | static_cast<std::uint32_t>(in[3]);
}

std::size_t max_payload_for(domain::RelayMessageType t)
{
    const auto v = static_cast<std::uint8_t>(t);
    if (v <= 0x1F)
        return RelayFrameCodec::kMaxControlPayload;
    return RelayFrameCodec::kMaxDataPayload;
}

} // namespace

infra::Result<std::vector<std::uint8_t>> RelayFrameCodec::encode(const Frame& frame)
{
    const std::size_t max_payload = max_payload_for(frame.type);
    if (frame.payload.size() > max_payload)
    {
        return infra::Error{"relay frame payload exceeds limit"};
    }

    std::vector<std::uint8_t> out;
    out.resize(kHeaderSize + frame.payload.size());

    out[0] = kVersion;
    out[1] = static_cast<std::uint8_t>(frame.type);
    write_u32_be(&out[2], static_cast<std::uint32_t>(frame.payload.size()));
    std::memcpy(&out[kHeaderSize], frame.payload.data(), frame.payload.size());

    return out;
}

infra::Result<RelayFrameCodec::Frame> RelayFrameCodec::decode(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.size() < kHeaderSize)
    {
        return infra::Error{"relay frame too short"};
    }
    if (bytes[0] != kVersion)
    {
        return infra::Error{"unknown protocol version"};
    }

    const auto type = domain::relay_message_type_from_wire(bytes[1]);
    if (!type)
    {
        return infra::Error{"unknown message type"};
    }

    const std::uint32_t length = read_u32_be(&bytes[2]);
    if (length > max_payload_for(*type))
    {
        return infra::Error{"relay frame length exceeds limit"};
    }
    if (bytes.size() != kHeaderSize + length)
    {
        return infra::Error{"relay frame length mismatch"};
    }

    Frame frame{};
    frame.type = *type;
    frame.payload.assign(bytes.begin() + static_cast<std::ptrdiff_t>(kHeaderSize), bytes.end());

    return frame;
}

} // namespace protocol
