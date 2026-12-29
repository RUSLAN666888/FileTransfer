#include "domain/fsm/rendezvous_fsm.h"

namespace domain
{

namespace
{

std::pair<RendezvousState, std::vector<RendezvousEffect>> to_accepted()
{
    return {RendezvousState::Accepted,
            {
                {RendezvousEffectType::PublishCreatePipe, RendezvousErrorCode::None},
                {RendezvousEffectType::PublishRendezvousDone, RendezvousErrorCode::None},
            }};
}

std::pair<RendezvousState, std::vector<RendezvousEffect>> to_rejected(RendezvousErrorCode reason)
{
    return {RendezvousState::Rejected,
            {
                {RendezvousEffectType::SendErrorToRequester, reason},
                {RendezvousEffectType::PublishRendezvousDone, RendezvousErrorCode::None},
            }};
}

std::pair<RendezvousState, std::vector<RendezvousEffect>> to_cancelled(bool notify_target)
{
    std::vector<RendezvousEffect> effects;
    if (notify_target)
    {
        effects.push_back({RendezvousEffectType::SendRendezvousCancelToTarget, RendezvousErrorCode::None});
    }
    effects.push_back({RendezvousEffectType::PublishRendezvousDone, RendezvousErrorCode::None});
    return {RendezvousState::Cancelled, std::move(effects)};
}

std::pair<RendezvousState, std::vector<RendezvousEffect>> to_expired(bool notify_requester)
{
    std::vector<RendezvousEffect> effects;
    if (notify_requester)
    {
        effects.push_back({RendezvousEffectType::SendErrorToRequester, RendezvousErrorCode::PeerOffline});
    }
    effects.push_back({RendezvousEffectType::PublishRendezvousDone, RendezvousErrorCode::None});
    return {RendezvousState::Expired, std::move(effects)};
}

} // namespace

std::pair<RendezvousState, std::vector<RendezvousEffect>> handle(RendezvousState state, const RendezvousEvent& event)
{
    if (state != RendezvousState::Pending)
    {
        // Terminal states: ignore late events (not PROTOCOL_VIOLATION).
        return {state, {}};
    }

    switch (event.type)
    {
    case RendezvousEventType::Accept:
        return to_accepted();

    case RendezvousEventType::Reject:
        return to_rejected(event.reason);

    case RendezvousEventType::Cancel:
        // Requester cancelled: tell target not to wait.
        return to_cancelled(true);

    case RendezvousEventType::Timeout:
        // Pending timer expired: tell requester the target is unreachable.
        return to_expired(true);

    case RendezvousEventType::RequesterDisconnected:
        // Requester gone: tell target the request is off.
        return to_cancelled(true);

    case RendezvousEventType::TargetDisconnected:
        // Target gone: tell requester the peer is offline.
        return to_expired(true);

    default:
        return {state, {}};
    }
}

} // namespace domain
