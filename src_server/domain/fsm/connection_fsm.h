#ifndef DOMAIN_CONNECTION_FSM_H
#define DOMAIN_CONNECTION_FSM_H

#include <cstdint>
#include <utility>
#include <vector>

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

/// @brief Error code carried by ERROR frames and by RegisterInvalid.
enum class ConnectionErrorCode : uint16_t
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

struct ConnectionEvent
{
    ConnectionEventType type;

    // Meaningful only for FrameReceived.
    ConnectionFrameType frame_type = ConnectionFrameType::Unknown;

    // Meaningful only for RegisterInvalid and FatalError.
    ConnectionErrorCode error = ConnectionErrorCode::None;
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
    ConnectionErrorCode error = ConnectionErrorCode::None;
};

/// @brief Connection lifecycle FSM (relay side).
std::pair<ConnectionState, std::vector<ConnectionEffect>> handle(ConnectionState state, const ConnectionEvent& event);

} // namespace domain

#endif
