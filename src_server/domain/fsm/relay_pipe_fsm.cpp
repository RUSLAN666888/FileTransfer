#include "domain/fsm/relay_pipe_fsm.h"

namespace domain
{

namespace
{

std::pair<RelayPipeState, std::vector<RelayPipeEffect>> to_closing(RelayPipeErrorCode error, bool notify_both)
{
    std::vector<RelayPipeEffect> effects;
    if (notify_both)
    {
        effects.push_back({RelayPipeEffectType::SendPipeCloseToBoth, error});
    }
    else
    {
        effects.push_back({RelayPipeEffectType::SendPipeCloseToOtherEndpoint, error});
    }
    effects.push_back({RelayPipeEffectType::ReleaseBuffers, RelayPipeErrorCode::None});
    return {RelayPipeState::Closing, std::move(effects)};
}

} // namespace

std::pair<RelayPipeState, std::vector<RelayPipeEffect>> handle(RelayPipeState state, const RelayPipeEvent& event)
{
    switch (state)
    {
    case RelayPipeState::Created:
        switch (event.type)
        {
        case RelayPipeEventType::BothOpened:
            return {RelayPipeState::Open,
                    {
                        {RelayPipeEffectType::SendPipeOpenToBoth, RelayPipeErrorCode::None},
                    }};
        case RelayPipeEventType::Shutdown:
            // Pipe was never opened: no PIPE_OPEN sent, no PIPE_CLOSE to send.
            return {RelayPipeState::Closing,
                    {
                        {RelayPipeEffectType::PublishPipeClosed, RelayPipeErrorCode::None},
                    }};
        default:
            return {state, {}};
        }

    case RelayPipeState::Open:
        switch (event.type)
        {
        case RelayPipeEventType::DataFromEndpoint:
            // No-op: RelayManager does the forwarding. FSM stays OPEN.
            return {RelayPipeState::Open, {}};

        case RelayPipeEventType::Overload:
            return to_closing(RelayPipeErrorCode::Overload, true);

        case RelayPipeEventType::EndpointDisconnected:
            // The surviving endpoint gets PIPE_CLOSE{PEER_DISCONNECTED}.
            // RelayManager resolves which endpoint is "other".
            return to_closing(RelayPipeErrorCode::PeerDisconnected, false);

        case RelayPipeEventType::CloseRequested:
            return to_closing(event.reason, true);

        case RelayPipeEventType::Shutdown:
            return to_closing(RelayPipeErrorCode::ServerShutdown, true);

        default:
            return {state, {}};
        }

    case RelayPipeState::Closing:
        if (event.type == RelayPipeEventType::CloseDone)
        {
            return {RelayPipeState::Closed, {}};
        }
        // Late PIPE_DATA, disconnect, etc. in CLOSING: ignore.
        return {state, {}};

    case RelayPipeState::Closed:
        return {state, {}};
    }
    return {state, {}};
}

} // namespace domain
