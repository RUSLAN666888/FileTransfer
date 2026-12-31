#ifndef DOMAIN_RELAY_MESSAGE_TYPE_H
#define DOMAIN_RELAY_MESSAGE_TYPE_H

#include <cstdint>
#include <optional>

namespace domain
{

/// @brief Relay-level message type, as carried in the frame header.
/// Values are the wire values. protocol::RelayFrameCodec uses this enum
/// directly;
enum class RelayMessageType : std::uint8_t
{
    Register = 0x01,
    RegisterOk = 0x02,
    Error = 0x03,
    RelayPing = 0x04,
    RelayPong = 0x05,
    RendezvousRequest = 0x10,
    RendezvousMatch = 0x11,
    RendezvousAccept = 0x12,
    RendezvousReject = 0x13,
    RendezvousCancel = 0x14,
    PipeOpen = 0x15,
    PipeClose = 0x16,
    PipeData = 0x20,
};

/// @return The message type for `wire`, or nullopt if `wire` is not a
///         known relay type.
inline std::optional<RelayMessageType> relay_message_type_from_wire(std::uint8_t wire)
{
    switch (wire)
    {
    case 0x01:
        return RelayMessageType::Register;
    case 0x02:
        return RelayMessageType::RegisterOk;
    case 0x03:
        return RelayMessageType::Error;
    case 0x04:
        return RelayMessageType::RelayPing;
    case 0x05:
        return RelayMessageType::RelayPong;
    case 0x10:
        return RelayMessageType::RendezvousRequest;
    case 0x11:
        return RelayMessageType::RendezvousMatch;
    case 0x12:
        return RelayMessageType::RendezvousAccept;
    case 0x13:
        return RelayMessageType::RendezvousReject;
    case 0x14:
        return RelayMessageType::RendezvousCancel;
    case 0x15:
        return RelayMessageType::PipeOpen;
    case 0x16:
        return RelayMessageType::PipeClose;
    case 0x20:
        return RelayMessageType::PipeData;
    default:
        return std::nullopt;
    }
}

} // namespace domain

#endif
