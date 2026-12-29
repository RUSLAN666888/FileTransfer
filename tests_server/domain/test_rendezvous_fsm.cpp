#include <gtest/gtest.h>

#include "domain/fsm/rendezvous_fsm.h"

using namespace domain;

using Result = std::pair<RendezvousState, std::vector<RendezvousEffect>>;

bool has_effect(const Result& r, RendezvousEffectType t)
{
    for (const auto& e : r.second)
        if (e.type == t)
            return true;
    return false;
}

const RendezvousEffect* find_effect(const Result& r, RendezvousEffectType t)
{
    for (const auto& e : r.second)
        if (e.type == t)
            return &e;
    return nullptr;
}

size_t effect_count(const Result& r) { return r.second.size(); }

RendezvousEvent ev(RendezvousEventType t) { return RendezvousEvent{t}; }

RendezvousEvent reject_ev(RendezvousErrorCode code)
{
    RendezvousEvent e{};
    e.type = RendezvousEventType::Reject;
    e.reason = code;
    return e;
}

// --- PENDING transitions ---------------------------------------------------

TEST(RendezvousFsm, AcceptPublishesCreatePipeThenDone)
{
    auto r = handle(RendezvousState::Pending, ev(RendezvousEventType::Accept));
    EXPECT_EQ(r.first, RendezvousState::Accepted);
    EXPECT_TRUE(has_effect(r, RendezvousEffectType::PublishCreatePipe));
    EXPECT_TRUE(has_effect(r, RendezvousEffectType::PublishRendezvousDone));
    EXPECT_FALSE(has_effect(r, RendezvousEffectType::SendErrorToRequester));
    EXPECT_FALSE(has_effect(r, RendezvousEffectType::SendRendezvousCancelToTarget));
    EXPECT_EQ(effect_count(r), 2u);
}

TEST(RendezvousFsm, RejectSendsErrorWithReason)
{
    auto r = handle(RendezvousState::Pending, reject_ev(RendezvousErrorCode::UserRejected));
    EXPECT_EQ(r.first, RendezvousState::Rejected);
    auto* err = find_effect(r, RendezvousEffectType::SendErrorToRequester);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(err->error, RendezvousErrorCode::UserRejected);
    EXPECT_TRUE(has_effect(r, RendezvousEffectType::PublishRendezvousDone));
    EXPECT_FALSE(has_effect(r, RendezvousEffectType::PublishCreatePipe));
    EXPECT_EQ(effect_count(r), 2u);
}

TEST(RendezvousFsm, RejectPreservesErrorCode)
{
    for (auto code : {RendezvousErrorCode::UserRejected, RendezvousErrorCode::PeerBusy, RendezvousErrorCode::Internal})
    {
        auto r = handle(RendezvousState::Pending, reject_ev(code));
        auto* err = find_effect(r, RendezvousEffectType::SendErrorToRequester);
        ASSERT_NE(err, nullptr) << "code=" << (int)code;
        EXPECT_EQ(err->error, code) << "code=" << (int)code;
    }
}

TEST(RendezvousFsm, CancelNotifiesTarget)
{
    auto r = handle(RendezvousState::Pending, ev(RendezvousEventType::Cancel));
    EXPECT_EQ(r.first, RendezvousState::Cancelled);
    EXPECT_TRUE(has_effect(r, RendezvousEffectType::SendRendezvousCancelToTarget));
    EXPECT_TRUE(has_effect(r, RendezvousEffectType::PublishRendezvousDone));
    EXPECT_EQ(effect_count(r), 2u);
}

TEST(RendezvousFsm, TimeoutSendsPeerOfflineToRequester)
{
    auto r = handle(RendezvousState::Pending, ev(RendezvousEventType::Timeout));
    EXPECT_EQ(r.first, RendezvousState::Expired);
    auto* err = find_effect(r, RendezvousEffectType::SendErrorToRequester);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(err->error, RendezvousErrorCode::PeerOffline);
    EXPECT_TRUE(has_effect(r, RendezvousEffectType::PublishRendezvousDone));
    EXPECT_EQ(effect_count(r), 2u);
}

TEST(RendezvousFsm, RequesterDisconnectedNotifiesTarget)
{
    auto r = handle(RendezvousState::Pending, ev(RendezvousEventType::RequesterDisconnected));
    EXPECT_EQ(r.first, RendezvousState::Cancelled);
    EXPECT_TRUE(has_effect(r, RendezvousEffectType::SendRendezvousCancelToTarget));
    EXPECT_TRUE(has_effect(r, RendezvousEffectType::PublishRendezvousDone));
}

TEST(RendezvousFsm, TargetDisconnectedSendsPeerOfflineToRequester)
{
    auto r = handle(RendezvousState::Pending, ev(RendezvousEventType::TargetDisconnected));
    EXPECT_EQ(r.first, RendezvousState::Expired);
    auto* err = find_effect(r, RendezvousEffectType::SendErrorToRequester);
    ASSERT_NE(err, nullptr);
    EXPECT_EQ(err->error, RendezvousErrorCode::PeerOffline);
    EXPECT_TRUE(has_effect(r, RendezvousEffectType::PublishRendezvousDone));
}

// --- Terminal states ignore everything -------------------------------------

TEST(RendezvousFsm, AcceptedIgnoresLateEvents)
{
    for (auto t : {RendezvousEventType::Accept, RendezvousEventType::Reject, RendezvousEventType::Cancel, RendezvousEventType::Timeout, RendezvousEventType::RequesterDisconnected,
                   RendezvousEventType::TargetDisconnected})
    {
        auto r = handle(RendezvousState::Accepted, ev(t));
        EXPECT_EQ(r.first, RendezvousState::Accepted) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

TEST(RendezvousFsm, RejectedIgnoresLateEvents)
{
    for (auto t : {RendezvousEventType::Accept, RendezvousEventType::Reject, RendezvousEventType::Cancel, RendezvousEventType::Timeout, RendezvousEventType::RequesterDisconnected,
                   RendezvousEventType::TargetDisconnected})
    {
        auto r = handle(RendezvousState::Rejected, ev(t));
        EXPECT_EQ(r.first, RendezvousState::Rejected) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

TEST(RendezvousFsm, CancelledIgnoresLateEvents)
{
    for (auto t : {RendezvousEventType::Accept, RendezvousEventType::Reject, RendezvousEventType::Cancel, RendezvousEventType::Timeout, RendezvousEventType::RequesterDisconnected,
                   RendezvousEventType::TargetDisconnected})
    {
        auto r = handle(RendezvousState::Cancelled, ev(t));
        EXPECT_EQ(r.first, RendezvousState::Cancelled) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

TEST(RendezvousFsm, ExpiredIgnoresLateEvents)
{
    for (auto t : {RendezvousEventType::Accept, RendezvousEventType::Reject, RendezvousEventType::Cancel, RendezvousEventType::Timeout, RendezvousEventType::RequesterDisconnected,
                   RendezvousEventType::TargetDisconnected})
    {
        auto r = handle(RendezvousState::Expired, ev(t));
        EXPECT_EQ(r.first, RendezvousState::Expired) << "event=" << (int)t;
        EXPECT_TRUE(r.second.empty()) << "event=" << (int)t;
    }
}

// --- Effect ordering -------------------------------------------------------

TEST(RendezvousFsm, DoneIsAlwaysLastEffect)
{
    // Accept: CreatePipe, Done
    auto r1 = handle(RendezvousState::Pending, ev(RendezvousEventType::Accept));
    ASSERT_EQ(effect_count(r1), 2u);
    EXPECT_EQ(r1.second.back().type, RendezvousEffectType::PublishRendezvousDone);

    // Reject: SendError, Done
    auto r2 = handle(RendezvousState::Pending, reject_ev(RendezvousErrorCode::UserRejected));
    ASSERT_EQ(effect_count(r2), 2u);
    EXPECT_EQ(r2.second.back().type, RendezvousEffectType::PublishRendezvousDone);

    // Cancel: SendCancel, Done
    auto r3 = handle(RendezvousState::Pending, ev(RendezvousEventType::Cancel));
    ASSERT_EQ(effect_count(r3), 2u);
    EXPECT_EQ(r3.second.back().type, RendezvousEffectType::PublishRendezvousDone);

    // Timeout: SendError, Done
    auto r4 = handle(RendezvousState::Pending, ev(RendezvousEventType::Timeout));
    ASSERT_EQ(effect_count(r4), 2u);
    EXPECT_EQ(r4.second.back().type, RendezvousEffectType::PublishRendezvousDone);
}

TEST(RendezvousFsm, CancelEffectOrderIsNotifyThenDone)
{
    auto r = handle(RendezvousState::Pending, ev(RendezvousEventType::Cancel));
    ASSERT_EQ(effect_count(r), 2u);
    EXPECT_EQ(r.second[0].type, RendezvousEffectType::SendRendezvousCancelToTarget);
    EXPECT_EQ(r.second[1].type, RendezvousEffectType::PublishRendezvousDone);
}

TEST(RendezvousFsm, ExpiredEffectOrderIsErrorThenDone)
{
    auto r = handle(RendezvousState::Pending, ev(RendezvousEventType::Timeout));
    ASSERT_EQ(effect_count(r), 2u);
    EXPECT_EQ(r.second[0].type, RendezvousEffectType::SendErrorToRequester);
    EXPECT_EQ(r.second[1].type, RendezvousEffectType::PublishRendezvousDone);
}
