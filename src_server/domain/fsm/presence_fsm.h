#ifndef DOMAIN_PRESENCE_FSM_H
#define DOMAIN_PRESENCE_FSM_H

#include <utility>
#include <vector>

namespace domain
{

enum class PresenceState
{
    Registered,
    Dead,
};

enum class PresenceEventType
{
    PingTick,
    PongReceived,
    PingTimeout,
    Disconnect,
};

struct PresenceEvent
{
    PresenceEventType type;
};

enum class PresenceEffectType
{
    SendRelayPing,
    StartPongTimer,
    ResetPongTimer,
    CancelTimers,
    PublishPeerDead,
};

struct PresenceEffect
{
    PresenceEffectType type;
};

/// @brief Presence lifecycle FSM (relay side).
/// Dead is terminal for this FSM instance. A new REGISTER creates a new
/// PresenceFsm (and therefore a new object in HeartbeatManager's map).
std::pair<PresenceState, std::vector<PresenceEffect>> handle(PresenceState state, const PresenceEvent& event);

} // namespace domain

#endif
