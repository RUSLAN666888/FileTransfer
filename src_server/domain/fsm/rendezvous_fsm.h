#ifndef DOMAIN_RENDEZVOUS_FSM_H
#define DOMAIN_RENDEZVOUS_FSM_H

#include <utility>
#include <vector>

#include "domain/value/relay_error_code.h"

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
    RelayErrorCode reason = RelayErrorCode::None;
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
    RelayErrorCode error = RelayErrorCode::None;
};

/// @brief Rendezvous request lifecycle FSM (relay side).мне
/// PublishRendezvousDone is always the last effect on a terminal
/// transition; RendezvousManager uses it to remove the pending record
/// from its map.
std::pair<RendezvousState, std::vector<RendezvousEffect>> handle(RendezvousState state, const RendezvousEvent& event);

} // namespace domain

#endif
