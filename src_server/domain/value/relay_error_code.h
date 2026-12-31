#ifndef DOMAIN_RELAY_ERROR_CODE_H
#define DOMAIN_RELAY_ERROR_CODE_H

#include <cstdint>

namespace domain
{

/// @brief Error code carried by relay ERROR frames and by FSM effects.
/// Mirrors protocol::ErrorCode; duplicated so domain does not depend on
/// protocol. Big-endian u16 on the wire.
enum class RelayErrorCode : std::uint16_t
{
    None = 0,
    PeerOffline = 1,
    PeerBusy = 2,
    RateLimited = 3,
    AlreadyRegistered = 4,
    ProtocolViolation = 5,
    Overload = 6,
    Internal = 7,
    UserRejected = 8,
    UserCancelled = 9,
    PeerDisconnected = 10,
    ServerShutdown = 11,
};

} // namespace domain

#endif
