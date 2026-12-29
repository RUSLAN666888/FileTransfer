#ifndef DOMAIN_RENDEZVOUS_FSM_H
#define DOMAIN_RENDEZVOUS_FSM_H

#include <cstdint>
#include <utility>
#include <vector>

namespace domain
{

enum class RendezvousState
{
    Pending,
    Accepted,
    Rejected,
    Cancelled,
    Expired,
};

/// @brief Error code carried by Reject{reason} and by ERROR frames
/// sent to the requester on timeout / target disconnect.
/// Mirrors protocol::ErrorCode; duplicated so domain does not depend on protocol.
enum class RendezvousErrorCode : uint16_t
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

enum class RendezvousEventType
{
    Accept,
    Reject,
    Cancel,
    Timeout,
    RequesterDisconnected,
    TargetDisconnected,
};

struct RendezvousEvent
{
    RendezvousEventType type;

    // Meaningful only for Reject.
    RendezvousErrorCode reason = RendezvousErrorCode::None;
};

enum class RendezvousEffectType
{
    PublishCreatePipe,
    SendErrorToRequester, // uses effect.error
    SendRendezvousCancelToTarget,
    PublishRendezvousDone,
};

struct RendezvousEffect
{
    RendezvousEffectType type;

    // Meaningful only when type == SendErrorToRequester.
    RendezvousErrorCode error = RendezvousErrorCode::None;
};

/// @brief Rendezvous request lifecycle FSM (relay side).
/// PublishRendezvousDone is always the last effect on a terminal
/// transition; RendezvousManager uses it to remove the pending record
/// from its map.
std::pair<RendezvousState, std::vector<RendezvousEffect>> handle(RendezvousState state, const RendezvousEvent& event);

} // namespace domain

#endif
