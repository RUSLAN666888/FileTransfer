#ifndef DOMAIN_CONNECTION_FSM_H
#define DOMAIN_CONNECTION_FSM_H

#include <cstdint>
#include <utility>
#include <vector>

#include "domain/value/relay_error_code.h"

namespace domain
{

enum class ConnectionState
{
    TlsHandshaking,
    TlsReady,
    Registered,
    Closing,
    Closed,
};

/// @brief Relay-level message type, as carried in the frame header.
enum class ConnectionFrameType : uint8_t
{
    Unknown,
    Register,
    RegisterOk,
    Error,
    RelayPing,
    RelayPong,
    RendezvousRequest,
    RendezvousMatch,
    RendezvousAccept,
    RendezvousReject,
    RendezvousCancel,
    PipeOpen,
    PipeClose,
    PipeData,
};

enum class ConnectionEventType
{
    TlsHandshakeOk,
    TlsHandshakeFail,
    FrameReceived,
    RegisterValid,
    RegisterInvalid,
    Disconnect,
    FatalError,
    Shutdown,
    CloseDone,
};

struct ConnectionEvent
{
    ConnectionEventType type;

    // Meaningful only for FrameReceived.
    ConnectionFrameType frame_type = ConnectionFrameType::Unknown;

    // Meaningful only for RegisterInvalid and FatalError.
    RelayErrorCode error = RelayErrorCode::None;
};

enum class ConnectionEffectType
{
    SendRegisterOk,
    SendError,
    PublishRegisterVerify,
    PublishPeerRegistered,
    CloseTransport,
    PublishConnectionFailed,
};

struct ConnectionEffect
{
    ConnectionEffectType type;

    // Meaningful only when type == SendError or PublishConnectionFailed.
    RelayErrorCode error = RelayErrorCode::None;
};

/// @brief Connection lifecycle FSM (relay side).
std::pair<ConnectionState, std::vector<ConnectionEffect>> handle(ConnectionState state, const ConnectionEvent& event);

} // namespace domain

#endif
