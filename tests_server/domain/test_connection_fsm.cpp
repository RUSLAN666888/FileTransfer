#include <gtest/gtest.h>

#include "domain/fsm/connection_fsm.h"

using namespace domain;

using Result = std::pair<ConnectionState, std::vector<ConnectionEffect>>;

// --- helpers ---------------------------------------------------------------

bool has_effect(const Result& r, ConnectionEffectType t)
{
    for (const auto& e : r.second)
    {
        if (e.type == t)
            return true;
    }
    return false;
}

const ConnectionEffect* find_effect(const Result& r, ConnectionEffectType t)
{
    for (const auto& e : r.second)
    {
        if (e.type == t)
            return &e;
    }
    return nullptr;
}

size_t effect_count(const Result& r) { return r.second.size(); }

ConnectionEvent ev(ConnectionEventType t)
{
    ConnectionEvent e{};
    e.type = t;
    return e;
}

ConnectionEvent frame_ev(ConnectionFrameType ft)
{
    ConnectionEvent e{};
    e.type = ConnectionEventType::FrameReceived;
    e.frame_type = ft;
    return e;
}

ConnectionEvent error_ev(ConnectionEventType t, RelayErrorCode code)
{
    ConnectionEvent e{};
    e.type = t;
    e.error = code;
    return e;
}

// --- TlsHandshaking --------------------------------------------------------

TEST(ConnectionFsm, HandshakeOkMovesToTlsReady)
{
    auto r = handle(ConnectionState::TlsHandshaking, ev(ConnectionEventType::TlsHandshakeOk));
    EXPECT_EQ(r.first, ConnectionState::TlsReady);
    EXPECT_TRUE(r.second.empty());
}

TEST(ConnectionFsm, HandshakeFailClosesWithoutError)
{
    auto r = handle(ConnectionState::TlsHandshaking, ev(ConnectionEventType::TlsHandshakeFail));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    // TLS not established: no SendError, only CloseTransport + PublishConnectionFailed
    EXPECT_FALSE(has_effect(r, ConnectionEffectType::SendError));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
    EXPECT_EQ(effect_count(r), 2u);
}

TEST(ConnectionFsm, HandshakeIgnoreUnexpectedEvents)
{
    // FrameReceived before TLS is ready — ignored, state unchanged, no effects.
    auto r = handle(ConnectionState::TlsHandshaking, frame_ev(ConnectionFrameType::Register));
    EXPECT_EQ(r.first, ConnectionState::TlsHandshaking);
    EXPECT_TRUE(r.second.empty());
}

TEST(ConnectionFsm, DisconnectInTlsHandshakingClosesWithoutError)
{
    auto r = handle(ConnectionState::TlsHandshaking, ev(ConnectionEventType::Disconnect));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    // TLS not established: no SendError, only CloseTransport + PublishConnectionFailed
    EXPECT_FALSE(has_effect(r, ConnectionEffectType::SendError));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
    EXPECT_EQ(effect_count(r), 2u);
}

// --- TlsReady --------------------------------------------------------------

TEST(ConnectionFsm, RegisterFrameRequestsVerification)
{
    auto r = handle(ConnectionState::TlsReady, frame_ev(ConnectionFrameType::Register));
    EXPECT_EQ(r.first, ConnectionState::TlsReady);
    EXPECT_EQ(effect_count(r), 1u);
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishRegisterVerify));
}

TEST(ConnectionFsm, NonRegisterFrameInTlsReadyIsProtocolViolation)
{
    for (auto ft : {ConnectionFrameType::RelayPong, ConnectionFrameType::RendezvousRequest, ConnectionFrameType::PipeData, ConnectionFrameType::Unknown})
    {
        auto r = handle(ConnectionState::TlsReady, frame_ev(ft));
        EXPECT_EQ(r.first, ConnectionState::Closing) << "frame_type=" << (int)ft;
        auto* err = find_effect(r, ConnectionEffectType::SendError);
        ASSERT_NE(err, nullptr) << "frame_type=" << (int)ft;
        EXPECT_EQ(err->error, RelayErrorCode::ProtocolViolation);
        EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
        EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
    }
}

TEST(ConnectionFsm, RegisterValidMovesToRegisteredAndSendsOk)
{
    auto r = handle(ConnectionState::TlsReady, ev(ConnectionEventType::RegisterValid));
    EXPECT_EQ(r.first, ConnectionState::Registered);
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::SendRegisterOk));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishPeerRegistered));
    EXPECT_FALSE(has_effect(r, ConnectionEffectType::SendError));
    EXPECT_FALSE(has_effect(r, ConnectionEffectType::CloseTransport));
}

TEST(ConnectionFsm, RegisterInvalidSendsErrorAndCloses)
{
    auto r = handle(ConnectionState::TlsReady, error_ev(ConnectionEventType::RegisterInvalid, RelayErrorCode::ProtocolViolation));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    auto* err = find_effect(r, ConnectionEffectType::SendError);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(err->error, RelayErrorCode::ProtocolViolation);
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
}

TEST(ConnectionFsm, RegisterInvalidPreservesErrorCode)
{
    for (auto code : {RelayErrorCode::ProtocolViolation, RelayErrorCode::Internal, RelayErrorCode::RateLimited})
    {
        auto r = handle(ConnectionState::TlsReady, error_ev(ConnectionEventType::RegisterInvalid, code));
        auto* err = find_effect(r, ConnectionEffectType::SendError);
        ASSERT_NE(err, nullptr);
        EXPECT_EQ(err->error, code);
    }
}

TEST(ConnectionFsm, DisconnectInTlsReadyClosesWithoutError)
{
    auto r = handle(ConnectionState::TlsReady, ev(ConnectionEventType::Disconnect));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    EXPECT_FALSE(has_effect(r, ConnectionEffectType::SendError));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
}

TEST(ConnectionFsm, FatalErrorInTlsReadyForwardsCode)
{
    auto r = handle(ConnectionState::TlsReady, error_ev(ConnectionEventType::FatalError, RelayErrorCode::ProtocolViolation));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    auto* err = find_effect(r, ConnectionEffectType::SendError);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(static_cast<int>(err->error), static_cast<int>(RelayErrorCode::ProtocolViolation));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
}

TEST(ConnectionFsm, ShutdownInTlsReadySendsShutdownButDoesNotPublishFailure)
{
    auto r = handle(ConnectionState::TlsReady, ev(ConnectionEventType::Shutdown));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    auto* err = find_effect(r, ConnectionEffectType::SendError);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(static_cast<int>(err->error), static_cast<int>(RelayErrorCode::ServerShutdown));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_FALSE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
}

// --- Registered ------------------------------------------------------------

TEST(ConnectionFsm, RegisterFrameInRegisteredIsAlreadyRegistered)
{
    auto r = handle(ConnectionState::Registered, frame_ev(ConnectionFrameType::Register));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    auto* err = find_effect(r, ConnectionEffectType::SendError);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(static_cast<int>(err->error), static_cast<int>(RelayErrorCode::AlreadyRegistered));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
}

TEST(ConnectionFsm, OtherFramesInRegisteredAreNoOpForFsm)
{
    // ConnectionManager dispatches these; FSM only tracks lifecycle.
    for (auto ft : {ConnectionFrameType::RelayPong, ConnectionFrameType::RendezvousRequest, ConnectionFrameType::RendezvousAccept, ConnectionFrameType::RendezvousReject,
                    ConnectionFrameType::RendezvousCancel, ConnectionFrameType::PipeData})
    {
        auto r = handle(ConnectionState::Registered, frame_ev(ft));
        EXPECT_EQ(r.first, ConnectionState::Registered) << "frame_type=" << (int)ft;
        EXPECT_TRUE(r.second.empty()) << "frame_type=" << (int)ft;
    }
}

TEST(ConnectionFsm, DisconnectInRegisteredClosesWithoutError)
{
    auto r = handle(ConnectionState::Registered, ev(ConnectionEventType::Disconnect));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    EXPECT_FALSE(has_effect(r, ConnectionEffectType::SendError));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
}

TEST(ConnectionFsm, FatalErrorInRegisteredForwardsCode)
{
    auto r = handle(ConnectionState::Registered, error_ev(ConnectionEventType::FatalError, RelayErrorCode::ProtocolViolation));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    auto* err = find_effect(r, ConnectionEffectType::SendError);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(static_cast<int>(err->error), static_cast<int>(RelayErrorCode::ProtocolViolation));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
}

TEST(ConnectionFsm, ShutdownInRegisteredSendsShutdownButDoesNotPublishFailure)
{
    auto r = handle(ConnectionState::Registered, ev(ConnectionEventType::Shutdown));
    EXPECT_EQ(r.first, ConnectionState::Closing);
    auto* err = find_effect(r, ConnectionEffectType::SendError);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(static_cast<int>(err->error), static_cast<int>(RelayErrorCode::ServerShutdown));
    EXPECT_TRUE(has_effect(r, ConnectionEffectType::CloseTransport));
    EXPECT_FALSE(has_effect(r, ConnectionEffectType::PublishConnectionFailed));
}

// --- Closing ---------------------------------------------------------------

TEST(ConnectionFsm, CloseDoneMovesToClosed)
{
    auto r = handle(ConnectionState::Closing, ev(ConnectionEventType::CloseDone));
    EXPECT_EQ(r.first, ConnectionState::Closed);
    EXPECT_TRUE(r.second.empty());
}

TEST(ConnectionFsm, ClosingIgnoresOtherEvents)
{
    for (auto t : {ConnectionEventType::TlsHandshakeOk, ConnectionEventType::TlsHandshakeFail, ConnectionEventType::RegisterValid, ConnectionEventType::RegisterInvalid,
                   ConnectionEventType::Disconnect, ConnectionEventType::FatalError, ConnectionEventType::Shutdown})
    {
        auto r = handle(ConnectionState::Closing, ev(t));
        EXPECT_EQ(r.first, ConnectionState::Closing) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

// --- Closed ----------------------------------------------------------------

TEST(ConnectionFsm, ClosedIsTerminal)
{
    for (auto t : {ConnectionEventType::TlsHandshakeOk, ConnectionEventType::TlsHandshakeFail, ConnectionEventType::RegisterValid, ConnectionEventType::RegisterInvalid,
                   ConnectionEventType::Disconnect, ConnectionEventType::FatalError, ConnectionEventType::Shutdown, ConnectionEventType::CloseDone})
    {
        auto r = handle(ConnectionState::Closed, ev(t));
        EXPECT_EQ(r.first, ConnectionState::Closed) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

// --- Ordering --------------------------------------------------------------

TEST(ConnectionFsm, ClosingEffectOrderIsSendErrorThenCloseThenPublish)
{
    // Protocol doc: SendError -> CloseTransport -> PublishConnectionFailed
    auto r = handle(ConnectionState::TlsReady, error_ev(ConnectionEventType::RegisterInvalid, RelayErrorCode::ProtocolViolation));
    ASSERT_EQ(effect_count(r), 3u);
    EXPECT_EQ(r.second[0].type, ConnectionEffectType::SendError);
    EXPECT_EQ(r.second[1].type, ConnectionEffectType::CloseTransport);
    EXPECT_EQ(r.second[2].type, ConnectionEffectType::PublishConnectionFailed);
}

TEST(ConnectionFsm, ClosingWithoutErrorHasOnlyCloseAndPublish)
{
    auto r = handle(ConnectionState::TlsReady, ev(ConnectionEventType::Disconnect));
    ASSERT_EQ(effect_count(r), 2u);
    EXPECT_EQ(r.second[0].type, ConnectionEffectType::CloseTransport);
    EXPECT_EQ(r.second[1].type, ConnectionEffectType::PublishConnectionFailed);
}

TEST(ConnectionFsm, ShutdownEffectOrderHasNoPublishFailure)
{
    auto r = handle(ConnectionState::Registered, ev(ConnectionEventType::Shutdown));
    ASSERT_EQ(effect_count(r), 2u);
    EXPECT_EQ(r.second[0].type, ConnectionEffectType::SendError);
    EXPECT_EQ(static_cast<int>(r.second[0].error), static_cast<int>(RelayErrorCode::ServerShutdown));
    EXPECT_EQ(r.second[1].type, ConnectionEffectType::CloseTransport);
}
