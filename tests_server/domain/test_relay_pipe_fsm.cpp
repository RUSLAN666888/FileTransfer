#include <gtest/gtest.h>

#include "domain/fsm/relay_pipe_fsm.h"

using namespace domain;

using Result = std::pair<RelayPipeState, std::vector<RelayPipeEffect>>;

bool has_effect(const Result& r, RelayPipeEffectType t)
{
    for (const auto& e : r.second)
        if (e.type == t)
            return true;
    return false;
}

const RelayPipeEffect* find_effect(const Result& r, RelayPipeEffectType t)
{
    for (const auto& e : r.second)
        if (e.type == t)
            return &e;
    return nullptr;
}

size_t effect_count(const Result& r) { return r.second.size(); }

RelayPipeEvent ev(RelayPipeEventType t) { return RelayPipeEvent{t}; }

RelayPipeEvent close_req(RelayPipeErrorCode reason)
{
    RelayPipeEvent e{};
    e.type = RelayPipeEventType::CloseRequested;
    e.reason = reason;
    return e;
}

// --- CREATED ---------------------------------------------------------------

TEST(RelayPipeFsm, BothOpenedSendsPipeOpenToBoth)
{
    auto r = handle(RelayPipeState::Created, ev(RelayPipeEventType::BothOpened));
    EXPECT_EQ(r.first, RelayPipeState::Open);
    EXPECT_TRUE(has_effect(r, RelayPipeEffectType::SendPipeOpenToBoth));
    EXPECT_EQ(effect_count(r), 1u);
}

TEST(RelayPipeFsm, CreatedIgnoresDataAndDisconnect)
{
    for (auto t : {RelayPipeEventType::DataFromEndpoint, RelayPipeEventType::EndpointDisconnected})
    {
        auto r = handle(RelayPipeState::Created, ev(t));
        EXPECT_EQ(r.first, RelayPipeState::Created) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

TEST(RelayPipeFsm, ShutdownInCreatedPublishesClosedWithoutPipeClose)
{
    auto r = handle(RelayPipeState::Created, ev(RelayPipeEventType::Shutdown));
    EXPECT_EQ(r.first, RelayPipeState::Closing);
    EXPECT_TRUE(has_effect(r, RelayPipeEffectType::PublishPipeClosed));
    EXPECT_FALSE(has_effect(r, RelayPipeEffectType::SendPipeCloseToBoth));
    EXPECT_FALSE(has_effect(r, RelayPipeEffectType::ReleaseBuffers));
    EXPECT_EQ(effect_count(r), 1u);
}

// --- OPEN ------------------------------------------------------------------

TEST(RelayPipeFsm, DataFromEndpointIsNoOpInOpen)
{
    auto r = handle(RelayPipeState::Open, ev(RelayPipeEventType::DataFromEndpoint));
    EXPECT_EQ(r.first, RelayPipeState::Open);
    EXPECT_TRUE(r.second.empty());
}

TEST(RelayPipeFsm, OverloadClosesWithOverloadToBoth)
{
    auto r = handle(RelayPipeState::Open, ev(RelayPipeEventType::Overload));
    EXPECT_EQ(r.first, RelayPipeState::Closing);
    auto* err = find_effect(r, RelayPipeEffectType::SendPipeCloseToBoth);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(err->error, RelayPipeErrorCode::Overload);
    EXPECT_TRUE(has_effect(r, RelayPipeEffectType::ReleaseBuffers));
    EXPECT_EQ(effect_count(r), 2u);
}

TEST(RelayPipeFsm, EndpointDisconnectedNotifiesOtherEndpointOnly)
{
    auto r = handle(RelayPipeState::Open, ev(RelayPipeEventType::EndpointDisconnected));
    EXPECT_EQ(r.first, RelayPipeState::Closing);
    auto* err = find_effect(r, RelayPipeEffectType::SendPipeCloseToOtherEndpoint);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(err->error, RelayPipeErrorCode::PeerDisconnected);
    EXPECT_FALSE(has_effect(r, RelayPipeEffectType::SendPipeCloseToBoth));
    EXPECT_TRUE(has_effect(r, RelayPipeEffectType::ReleaseBuffers));
    EXPECT_EQ(effect_count(r), 2u);
}

TEST(RelayPipeFsm, CloseRequestedForwardsReasonToBoth)
{
    auto r = handle(RelayPipeState::Open, close_req(RelayPipeErrorCode::PeerDisconnected));
    EXPECT_EQ(r.first, RelayPipeState::Closing);
    auto* err = find_effect(r, RelayPipeEffectType::SendPipeCloseToBoth);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(err->error, RelayPipeErrorCode::PeerDisconnected);
    EXPECT_TRUE(has_effect(r, RelayPipeEffectType::ReleaseBuffers));
}

TEST(RelayPipeFsm, CloseRequestedPreservesReason)
{
    for (auto code : {RelayPipeErrorCode::PeerDisconnected, RelayPipeErrorCode::Overload, RelayPipeErrorCode::Internal})
    {
        auto r = handle(RelayPipeState::Open, close_req(code));
        auto* err = find_effect(r, RelayPipeEffectType::SendPipeCloseToBoth);
        ASSERT_NE(err, nullptr) << "code=" << (int)code;
        EXPECT_EQ(err->error, code) << "code=" << (int)code;
    }
}

TEST(RelayPipeFsm, ShutdownInOpenSendsServerShutdownToBoth)
{
    auto r = handle(RelayPipeState::Open, ev(RelayPipeEventType::Shutdown));
    EXPECT_EQ(r.first, RelayPipeState::Closing);
    auto* err = find_effect(r, RelayPipeEffectType::SendPipeCloseToBoth);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(err->error, RelayPipeErrorCode::ServerShutdown);
    EXPECT_TRUE(has_effect(r, RelayPipeEffectType::ReleaseBuffers));
}

// --- CLOSING ---------------------------------------------------------------

TEST(RelayPipeFsm, CloseDoneMovesToClosed)
{
    auto r = handle(RelayPipeState::Closing, ev(RelayPipeEventType::CloseDone));
    EXPECT_EQ(r.first, RelayPipeState::Closed);
    EXPECT_TRUE(r.second.empty());
}

TEST(RelayPipeFsm, ClosingIgnoresLateEvents)
{
    for (auto t : {RelayPipeEventType::BothOpened, RelayPipeEventType::DataFromEndpoint, RelayPipeEventType::EndpointDisconnected, RelayPipeEventType::CloseRequested,
                   RelayPipeEventType::Overload, RelayPipeEventType::Shutdown})
    {
        auto r = handle(RelayPipeState::Closing, ev(t));
        EXPECT_EQ(r.first, RelayPipeState::Closing) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

// --- CLOSED ----------------------------------------------------------------

TEST(RelayPipeFsm, ClosedIsTerminal)
{
    for (auto t : {RelayPipeEventType::BothOpened, RelayPipeEventType::DataFromEndpoint, RelayPipeEventType::EndpointDisconnected, RelayPipeEventType::CloseRequested,
                   RelayPipeEventType::Overload, RelayPipeEventType::Shutdown, RelayPipeEventType::CloseDone})
    {
        auto r = handle(RelayPipeState::Closed, ev(t));
        EXPECT_EQ(r.first, RelayPipeState::Closed) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

// --- Effect ordering -------------------------------------------------------

TEST(RelayPipeFsm, ClosingEffectOrderIsPipeCloseThenRelease)
{
    auto r = handle(RelayPipeState::Open, ev(RelayPipeEventType::Overload));
    ASSERT_EQ(effect_count(r), 2u);
    EXPECT_EQ(r.second[0].type, RelayPipeEffectType::SendPipeCloseToBoth);
    EXPECT_EQ(r.second[1].type, RelayPipeEffectType::ReleaseBuffers);
}

TEST(RelayPipeFsm, EndpointDisconnectedEffectOrderIsOtherThenRelease)
{
    auto r = handle(RelayPipeState::Open, ev(RelayPipeEventType::EndpointDisconnected));
    ASSERT_EQ(effect_count(r), 2u);
    EXPECT_EQ(r.second[0].type, RelayPipeEffectType::SendPipeCloseToOtherEndpoint);
    EXPECT_EQ(r.second[1].type, RelayPipeEffectType::ReleaseBuffers);
}
