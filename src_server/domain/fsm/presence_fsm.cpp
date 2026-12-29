#include "domain/fsm/presence_fsm.h"

namespace domain
{

namespace
{

std::pair<PresenceState, std::vector<PresenceEffect>> to_dead(bool cancel_timers)
{
    std::vector<PresenceEffect> effects;
    if (cancel_timers)
    {
        effects.push_back({PresenceEffectType::CancelTimers});
    }
    effects.push_back({PresenceEffectType::PublishPeerDead});
    return {PresenceState::Dead, std::move(effects)};
}

} // namespace

std::pair<PresenceState, std::vector<PresenceEffect>> handle(PresenceState state, const PresenceEvent& event)
{
    switch (state)
    {
    case PresenceState::Registered:
        switch (event.type)
        {
        case PresenceEventType::PingTick:
            return {PresenceState::Registered,
                    {
                        {PresenceEffectType::SendRelayPing},
                        {PresenceEffectType::StartPongTimer},
                    }};
        case PresenceEventType::PongReceived:
            return {PresenceState::Registered,
                    {
                        {PresenceEffectType::ResetPongTimer},
                    }};
        case PresenceEventType::PingTimeout:
            // Pong timer expired: liveness lost. No timers to cancel —
            // PingTick timer is cancelled by HeartbeatManager when it
            // removes the peer from its map on PeerDead.
            return to_dead(false);
        case PresenceEventType::Disconnect:
            // Connection closed before timeout: cancel pending timers.
            return to_dead(true);
        default:
            return {state, {}};
        }

    case PresenceState::Dead:
        return {state, {}};
    }
    return {state, {}};
}

} // namespace domain
