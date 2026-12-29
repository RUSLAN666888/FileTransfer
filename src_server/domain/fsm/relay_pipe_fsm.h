#ifndef DOMAIN_RELAY_PIPE_FSM_H
#define DOMAIN_RELAY_PIPE_FSM_H

#include <cstdint>
#include <utility>
#include <vector>

namespace domain
{

enum class RelayPipeState
{
    Created,
    Open,
    Closing,
    Closed,
};

/// @brief Error code carried by PIPE_CLOSE{reason} and by CloseRequested{reason}.
/// Mirrors protocol::ErrorCode; duplicated so domain does not depend on protocol.
enum class RelayPipeErrorCode : uint16_t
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

enum class RelayPipeEventType
{
    BothOpened,
    DataFromEndpoint,
    EndpointDisconnected,
    CloseRequested,
    Overload,
    Shutdown,
    CloseDone,
};

struct RelayPipeEvent
{
    RelayPipeEventType type;

    // Meaningful only for DataFromEndpoint and EndpointDisconnected.
    // The FSM does not know which endpoint is which; it only forwards the
    // fact "one endpoint did X". RelayManager resolves the opposite
    // endpoint when it executes the effects.
    //
    // conn_id is not stored here; RelayManager knows it from the context
    // in which it called handle(). The field is intentionally absent so
    // domain does not depend on app-level identifiers.

    // Meaningful only for CloseRequested.
    RelayPipeErrorCode reason = RelayPipeErrorCode::None;
};

enum class RelayPipeEffectType
{
    SendPipeOpenToBoth,
    SendPipeCloseToBoth,          // uses effect.error
    SendPipeCloseToOtherEndpoint, // uses effect.error; RelayManager resolves "other"
    ReleaseBuffers,
    PublishPipeClosed,
};

struct RelayPipeEffect
{
    RelayPipeEffectType type;

    // Meaningful only when type is SendPipeCloseToBoth or SendPipeCloseToOtherEndpoint.
    RelayPipeErrorCode error = RelayPipeErrorCode::None;
};

/// @brief Relay pipe lifecycle FSM.
///
/// Pure function. Owns pipe lifecycle from CREATED to CLOSED. Does not
/// forward data, does not own buffers, does not know pipe_id or conn_id.
///
/// DataFromEndpoint is a no-op in OPEN: the FSM stays OPEN and returns no
/// effects. Forwarding is RelayManager's job; the FSM is invoked so that
/// there is a single place that decides "this event is valid in the
/// current state". If the event arrives in a state where it is not valid
/// (e.g. DataFromEndpoint in CLOSING), the FSM returns no effects and the
/// RelayManager drops it — not PROTOCOL_VIOLATION, because the pipe is
/// already closing and a late PIPE_DATA frame from the peer is harmless.
///
/// DataFromEndpoint from a non-endpoint connection is rejected in
/// RelayManager before calling handle(); the FSM never sees it.
std::pair<RelayPipeState, std::vector<RelayPipeEffect>> handle(RelayPipeState state, const RelayPipeEvent& event);

} // namespace domain

#endif
