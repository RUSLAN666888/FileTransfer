#include <gtest/gtest.h>

#include "domain/fsm/presence_fsm.h"

using namespace domain;

using Result = std::pair<PresenceState, std::vector<PresenceEffect>>;

bool has_effect(const Result& r, PresenceEffectType t)
{
    for (const auto& e : r.second)
        if (e.type == t)
            return true;
    return false;
}

size_t effect_count(const Result& r) { return r.second.size(); }

PresenceEvent ev(PresenceEventType t) { return PresenceEvent{t}; }

TEST(PresenceFsm, PingTickSendsPingAndStartsPongTimer)
{
    auto r = handle(PresenceState::Registered, ev(PresenceEventType::PingTick));
    EXPECT_EQ(r.first, PresenceState::Registered);
    EXPECT_TRUE(has_effect(r, PresenceEffectType::SendRelayPing));
    EXPECT_TRUE(has_effect(r, PresenceEffectType::StartPongTimer));
    EXPECT_EQ(effect_count(r), 2u);
}

TEST(PresenceFsm, PongReceivedResetsPongTimer)
{
    auto r = handle(PresenceState::Registered, ev(PresenceEventType::PongReceived));
    EXPECT_EQ(r.first, PresenceState::Registered);
    EXPECT_TRUE(has_effect(r, PresenceEffectType::ResetPongTimer));
    EXPECT_EQ(effect_count(r), 1u);
}

TEST(PresenceFsm, PingTimeoutMovesToDeadWithoutCancelTimers)
{
    auto r = handle(PresenceState::Registered, ev(PresenceEventType::PingTimeout));
    EXPECT_EQ(r.first, PresenceState::Dead);
    EXPECT_TRUE(has_effect(r, PresenceEffectType::PublishPeerDead));
    EXPECT_FALSE(has_effect(r, PresenceEffectType::CancelTimers));
    EXPECT_EQ(effect_count(r), 1u);
}

TEST(PresenceFsm, DisconnectMovesToDeadWithCancelTimers)
{
    auto r = handle(PresenceState::Registered, ev(PresenceEventType::Disconnect));
    EXPECT_EQ(r.first, PresenceState::Dead);
    EXPECT_TRUE(has_effect(r, PresenceEffectType::CancelTimers));
    EXPECT_TRUE(has_effect(r, PresenceEffectType::PublishPeerDead));
    EXPECT_EQ(effect_count(r), 2u);
}

TEST(PresenceFsm, DeadIsTerminal)
{
    for (auto t : {PresenceEventType::PingTick, PresenceEventType::PongReceived, PresenceEventType::PingTimeout, PresenceEventType::Disconnect})
    {
        auto r = handle(PresenceState::Dead, ev(t));
        EXPECT_EQ(r.first, PresenceState::Dead) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

TEST(PresenceFsm, DeadEffectOrderIsCancelThenPublish)
{
    auto r = handle(PresenceState::Registered, ev(PresenceEventType::Disconnect));
    ASSERT_EQ(effect_count(r), 2u);
    EXPECT_EQ(r.second[0].type, PresenceEffectType::CancelTimers);
    EXPECT_EQ(r.second[1].type, PresenceEffectType::PublishPeerDead);
}

TEST(PresenceFsm, PongReceivedDoesNotChangeState)
{
    auto r = handle(PresenceState::Registered, ev(PresenceEventType::PongReceived));
    EXPECT_EQ(r.first, PresenceState::Registered);
    EXPECT_FALSE(has_effect(r, PresenceEffectType::PublishPeerDead));
}
