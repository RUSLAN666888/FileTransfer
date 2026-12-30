#ifndef APP_EVENTS_H
#define APP_EVENTS_H

#include <array>
#include <cstdint>

#include "domain/fsm/connection_fsm.h"
#include "domain/value/peer_id.h"

namespace app
{

using ConnectionId = std::uint64_t;
using SessionNonce = std::array<std::uint8_t, 32>;

// --- from ConnectionManager ---

struct RegisterVerifyRequest
{
    ConnectionId conn_id;
    domain::PeerId peer_id;
    std::array<std::uint8_t, 32> pubkey;
    SessionNonce nonce;
    std::array<std::uint8_t, 64> signature;
};

struct ConnectionFailed
{
    ConnectionId conn_id;
    domain::ConnectionErrorCode error;
};

// --- from PeerRegistry ---

struct RegisterValid
{
    ConnectionId conn_id;
    domain::PeerId peer_id;
};

struct RegisterInvalid
{
    ConnectionId conn_id;
    domain::ConnectionErrorCode error;
};

struct PeerRegistered
{
    domain::PeerId peer_id;
    ConnectionId conn_id;
};

struct PeerUnregistered
{
    domain::PeerId peer_id;
};

// --- from HeartbeatManager ---

struct PeerDead
{
    domain::PeerId peer_id;
    ConnectionId conn_id;
};

} // namespace app

#endif
