#include "domain/fsm/connection_fsm.h"

namespace domain
{

namespace
{

std::pair<ConnectionState, std::vector<ConnectionEffect>> to_closing(RelayErrorCode error, bool publish_failure)
{
    std::vector<ConnectionEffect> effects;
    if (error != RelayErrorCode::None)
    {
        effects.push_back({ConnectionEffectType::SendError, error});
    }
    effects.push_back({ConnectionEffectType::CloseTransport, RelayErrorCode::None});
    if (publish_failure)
    {
        effects.push_back({ConnectionEffectType::PublishConnectionFailed, error});
    }
    return {ConnectionState::Closing, std::move(effects)};
}

} // namespace

std::pair<ConnectionState, std::vector<ConnectionEffect>> handle(ConnectionState state, const ConnectionEvent& event)
{
    switch (state)
    {
    case ConnectionState::TlsHandshaking:
        switch (event.type)
        {
        case ConnectionEventType::TlsHandshakeOk:
            return {ConnectionState::TlsReady, {}};
        case ConnectionEventType::TlsHandshakeFail:
            return to_closing(RelayErrorCode::None, true);
        case ConnectionEventType::Disconnect:
            return to_closing(RelayErrorCode::None, true);
        case ConnectionEventType::FatalError:
            return to_closing(event.error, true);
        case ConnectionEventType::Shutdown:
            return to_closing(RelayErrorCode::ServerShutdown, false);
        default:
            return {state, {}};
        }

    case ConnectionState::TlsReady:
        switch (event.type)
        {
        case ConnectionEventType::FrameReceived:
            if (event.frame_type == ConnectionFrameType::Register)
            {
                return {ConnectionState::TlsReady,
                        {
                            {ConnectionEffectType::PublishRegisterVerify, RelayErrorCode::None},
                        }};
            }
            return to_closing(RelayErrorCode::ProtocolViolation, true);
        case ConnectionEventType::RegisterValid:
            return {ConnectionState::Registered,
                    {
                        {ConnectionEffectType::SendRegisterOk, RelayErrorCode::None},
                        {ConnectionEffectType::PublishPeerRegistered, RelayErrorCode::None},
                    }};
        case ConnectionEventType::RegisterInvalid:
            return to_closing(event.error, true);
        case ConnectionEventType::Disconnect:
            return to_closing(RelayErrorCode::None, true);
        case ConnectionEventType::FatalError:
            return to_closing(event.error, true);
        case ConnectionEventType::Shutdown:
            return to_closing(RelayErrorCode::ServerShutdown, false);
        default:
            return {state, {}};
        }

    case ConnectionState::Registered:
        switch (event.type)
        {
        case ConnectionEventType::FrameReceived:
            if (event.frame_type == ConnectionFrameType::Register)
            {
                return to_closing(RelayErrorCode::AlreadyRegistered, true);
            }
            return {ConnectionState::Registered, {}};
        case ConnectionEventType::Disconnect:
            return to_closing(RelayErrorCode::None, true);
        case ConnectionEventType::FatalError:
            return to_closing(event.error, true);
        case ConnectionEventType::Shutdown:
            return to_closing(RelayErrorCode::ServerShutdown, false);
        default:
            return {state, {}};
        }

    case ConnectionState::Closing:
        if (event.type == ConnectionEventType::CloseDone)
        {
            return {ConnectionState::Closed, {}};
        }
        return {state, {}};

    case ConnectionState::Closed:
        return {state, {}};
    }
    return {state, {}};
}

} // namespace domain
