#ifndef PROTOCOL_MESSAGE_TYPE_H
#define PROTOCOL_MESSAGE_TYPE_H

#include <array>
#include <cstdint>
#include <optional>
#include <utility>

namespace protocol
{

/// Wire values are explicit and stable: append only, never renumber.
enum class MessageType : std::uint8_t
{
    Ping = 0x01,
    Pong = 0x02,
    Error = 0x03,
    FileOffer = 0x10,
    FileAccept = 0x11,
    FileReject = 0x12,
    Chunk = 0x13,
    ChunkAck = 0x14,
    Pause = 0x15,
    Resume = 0x16,
    Cancel = 0x17,
    ResumeRequest = 0x18,
    ResumeAccept = 0x19,
    ResumeReject = 0x1A,
    Complete = 0x1B,
};

inline constexpr std::array<std::pair<MessageType, std::uint8_t>, 15> kWireTable{{
    {MessageType::Ping, 0x01},
    {MessageType::Pong, 0x02},
    {MessageType::Error, 0x03},
    {MessageType::FileOffer, 0x10},
    {MessageType::FileAccept, 0x11},
    {MessageType::FileReject, 0x12},
    {MessageType::Chunk, 0x13},
    {MessageType::ChunkAck, 0x14},
    {MessageType::Pause, 0x15},
    {MessageType::Resume, 0x16},
    {MessageType::Cancel, 0x17},
    {MessageType::ResumeRequest, 0x18},
    {MessageType::ResumeAccept, 0x19},
    {MessageType::ResumeReject, 0x1A},
    {MessageType::Complete, 0x1B},
}};

/// @return The matching type, or std::nullopt for an unknown wire value.
inline std::optional<MessageType> message_type_from_wire(std::uint8_t v)
{
    for (const auto& [type, wire] : kWireTable)
    {
        if (wire == v)
            return type;
    }
    return std::nullopt;
}

/// @return The wire byte for @p t.
inline std::uint8_t message_type_to_wire(MessageType t)
{
    for (const auto& [type, wire] : kWireTable)
    {
        if (type == t)
            return wire;
    }
    return 0x00;
}

/// @return true for Ping/Pong; Error is decided by transfer_id, not type.
inline bool is_session_level(MessageType t) { return t == MessageType::Ping || t == MessageType::Pong; }

} // namespace protocol

#endif
