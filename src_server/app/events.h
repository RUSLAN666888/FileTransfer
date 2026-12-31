#ifndef APP_EVENTS_H
#define APP_EVENTS_H

#include <array>
#include <cstdint>
#include <vector>

#include "domain/value/peer_id.h"
#include "domain/value/relay_error_code.h"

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
    domain::RelayErrorCode error;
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
    domain::RelayErrorCode error;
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

struct FatalError
{
    ConnectionId conn_id;
    domain::RelayErrorCode error;
};

struct PongReceived
{
    ConnectionId conn_id;
};

struct RendezvousRequestReceived
{
    ConnectionId conn_id;
    domain::PeerId target_peer_id;
    std::array<std::uint8_t, 32> session_nonce;
};

struct RendezvousAcceptReceived
{
    ConnectionId conn_id;
    std::array<std::uint8_t, 32> session_nonce;
};

// struct RendezvousRejectReceived
// {
//     ConnectionId conn_id;
//     std::array<std::uint8_t, 32> session_nonce;
//     domain::RendezvousErrorCode reason;
// };

struct RendezvousCancelReceived
{
    ConnectionId conn_id;
    std::array<std::uint8_t, 32> session_nonce;
};

struct RelayDataReceived
{
    ConnectionId conn_id;
    std::uint32_t pipe_id;
    std::vector<std::uint8_t> payload;
};

} // namespace app

#endif
