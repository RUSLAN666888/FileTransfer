#include "domain/fsm/transfer_fsm.h"

#include <gtest/gtest.h>

namespace
{

using domain::handle;
using domain::ReasonCode;
using domain::SessionCloseReason;
using domain::TransferEffect;
using domain::TransferEffectType;
using domain::TransferEvent;
using domain::TransferEventType;
using domain::TransferSide;
using domain::TransferState;
using domain::UserMessage;

// --- helpers ---

TransferEvent ev(TransferEventType t) { return TransferEvent{t}; }

bool has_effect(const std::vector<TransferEffect>& effects, TransferEffectType t)
{
    for (const auto& e : effects)
        if (e.type == t)
            return true;
    return false;
}

const TransferEffect* find_effect(const std::vector<TransferEffect>& effects, TransferEffectType t)
{
    for (const auto& e : effects)
        if (e.type == t)
            return &e;
    return nullptr;
}

// ---------------------------------------------------------------------------
// 1. Transitions from PROTOCOL.md §Transitions
//
// Each row of the table is one case here. The test asserts the resulting
// state and the presence of the effects the doc names in the Action column.
// It does NOT assert the exact effect list (order, extra KeepPart, etc.),
// so that adding a new effect later does not break the test.
//
// If PROTOCOL.md changes, change the row here first; then the FSM.
// ---------------------------------------------------------------------------

struct TransitionCase
{
    const char* name; // short label for failure messages
    TransferState from;
    TransferSide side;
    TransferEventType event;
    TransferState expected;
    std::vector<TransferEffectType> required_effects;
};

class TransitionsTest : public ::testing::TestWithParam<TransitionCase>
{
};

TEST_P(TransitionsTest, MatchesProtocolTable)
{
    const auto& c = GetParam();
    auto [state, effects] = handle(c.from, c.side, ev(c.event));

    EXPECT_EQ(state, c.expected) << c.name;
    for (auto t : c.required_effects)
    {
        EXPECT_TRUE(has_effect(effects, t)) << c.name << ": missing effect type " << static_cast<int>(t);
    }
}

INSTANTIATE_TEST_SUITE_P(
    ProtocolTable, TransitionsTest,
    ::testing::Values(
        // IDLE
        TransitionCase{
            "IDLE/S/user adds file", TransferState::Idle, TransferSide::Sender, TransferEventType::UserAddFile, TransferState::Offered, {TransferEffectType::SendFileOffer}},
        TransitionCase{"IDLE/R/recv FILE_OFFER", TransferState::Idle, TransferSide::Receiver, TransferEventType::FileOfferReceived, TransferState::Offered, {}},
        TransitionCase{"IDLE/S/recv RESUME_REQUEST",
                       TransferState::Idle,
                       TransferSide::Sender,
                       TransferEventType::ResumeRequestReceived,
                       TransferState::Active,
                       {TransferEffectType::SendResumeAccept}},
        TransitionCase{"IDLE/S/recv RESUME_REQUEST file changed",
                       TransferState::Idle,
                       TransferSide::Sender,
                       TransferEventType::ResumeRequestFileChanged,
                       TransferState::Rejected,
                       {TransferEffectType::SendResumeReject}},

        // OFFERED
        TransitionCase{"OFFERED/S/recv FILE_ACCEPT",
                       TransferState::Offered,
                       TransferSide::Sender,
                       TransferEventType::FileAcceptReceived,
                       TransferState::Active,
                       {TransferEffectType::SendChunk}},
        TransitionCase{"OFFERED/S/recv FILE_REJECT",
                       TransferState::Offered,
                       TransferSide::Sender,
                       TransferEventType::FileRejectReceived,
                       TransferState::Rejected,
                       {TransferEffectType::NotifyUser}},
        TransitionCase{
            "OFFERED/R/accept", TransferState::Offered, TransferSide::Receiver, TransferEventType::UserAccept, TransferState::Active, {TransferEffectType::SendFileAccept}},
        TransitionCase{
            "OFFERED/R/reject", TransferState::Offered, TransferSide::Receiver, TransferEventType::UserReject, TransferState::Rejected, {TransferEffectType::SendFileReject}},
        TransitionCase{"OFFERED/timeout", TransferState::Offered, TransferSide::Sender, TransferEventType::OfferTimeout, TransferState::Failed, {}},

        // ACTIVE
        TransitionCase{
            "ACTIVE/R/recv CHUNK", TransferState::Active, TransferSide::Receiver, TransferEventType::ChunkReceived, TransferState::Active, {TransferEffectType::SendChunkAck}},
        TransitionCase{"ACTIVE/S/recv CHUNK_ACK", TransferState::Active, TransferSide::Sender, TransferEventType::ChunkAckReceived, TransferState::Active, {}},
        TransitionCase{"ACTIVE/recv PAUSE", TransferState::Active, TransferSide::Sender, TransferEventType::PauseReceived, TransferState::Paused, {}},
        TransitionCase{"ACTIVE/user pause", TransferState::Active, TransferSide::Sender, TransferEventType::UserPause, TransferState::Paused, {TransferEffectType::SendPause}},
        TransitionCase{"ACTIVE/recv CANCEL", TransferState::Active, TransferSide::Receiver, TransferEventType::CancelReceived, TransferState::Cancelled, {}},
        TransitionCase{
            "ACTIVE/user cancel", TransferState::Active, TransferSide::Sender, TransferEventType::UserCancel, TransferState::Cancelled, {TransferEffectType::SendCancel}},
        TransitionCase{"ACTIVE/S/last CHUNK_ACK",
                       TransferState::Active,
                       TransferSide::Sender,
                       TransferEventType::LastChunkAckReceived,
                       TransferState::Done,
                       {TransferEffectType::SendComplete}},
        TransitionCase{"ACTIVE/R/last CHUNK written",
                       TransferState::Active,
                       TransferSide::Receiver,
                       TransferEventType::LastChunkWritten,
                       TransferState::Done,
                       {TransferEffectType::RenamePartToFinal}},
        TransitionCase{"ACTIVE/R/recv COMPLETE", TransferState::Active, TransferSide::Receiver, TransferEventType::CompleteReceived, TransferState::Active, {}},

        // PAUSED
        TransitionCase{"PAUSED/recv RESUME", TransferState::Paused, TransferSide::Sender, TransferEventType::ResumeReceived, TransferState::Active, {}},
        TransitionCase{"PAUSED/user resume", TransferState::Paused, TransferSide::Sender, TransferEventType::UserResume, TransferState::Active, {TransferEffectType::SendResume}},
        TransitionCase{"PAUSED/recv CANCEL", TransferState::Paused, TransferSide::Receiver, TransferEventType::CancelReceived, TransferState::Cancelled, {}},

        // RESUME_PENDING
        TransitionCase{
            "RESUME_PENDING/recv RESUME_ACCEPT", TransferState::ResumePending, TransferSide::Receiver, TransferEventType::ResumeAcceptReceived, TransferState::Active, {}},
        TransitionCase{"RESUME_PENDING/recv RESUME_REJECT",
                       TransferState::ResumePending,
                       TransferSide::Receiver,
                       TransferEventType::ResumeRejectReceived,
                       TransferState::Rejected,
                       {TransferEffectType::NotifyUser}},
        TransitionCase{"RESUME_PENDING/timeout", TransferState::ResumePending, TransferSide::Receiver, TransferEventType::ResumeTimeout, TransferState::Failed, {}}));

// ---------------------------------------------------------------------------
// 2. PROTOCOL_VIOLATION cases from PROTOCOL.md §Special messages
//
// A message that is not valid for the current (state, side) must produce
// Failed + SendError{ProtocolViolation} + CloseSession. This is how the FSM
// tells TransferManager "the peer violated the protocol; close the session".
//
// If you remove a `case` from the FSM (like CANCEL in OFFERED), add the
// pair here. If you add a `case`, remove it from here.
// ---------------------------------------------------------------------------

struct ViolationCase
{
    const char* name;
    TransferState state;
    TransferSide side;
    TransferEventType event;
};

class ViolationTest : public ::testing::TestWithParam<ViolationCase>
{
};

TEST_P(ViolationTest, ProducesProtocolViolation)
{
    const auto& c = GetParam();
    auto [state, effects] = handle(c.state, c.side, ev(c.event));

    EXPECT_EQ(state, TransferState::Failed) << c.name;
    const auto* err = find_effect(effects, TransferEffectType::SendError);
    ASSERT_NE(err, nullptr) << c.name;
    ASSERT_TRUE(err->reason_code.has_value()) << c.name;
    EXPECT_EQ(*err->reason_code, ReasonCode::ProtocolViolation) << c.name;
    EXPECT_TRUE(has_effect(effects, TransferEffectType::CloseSession)) << c.name;
}

INSTANTIATE_TEST_SUITE_P(SpecialMessages, ViolationTest,
                         ::testing::Values(
                             // CHUNK_ACK is S-only, ACTIVE-only.
                             ViolationCase{"IDLE/S/recv CHUNK_ACK", TransferState::Idle, TransferSide::Sender, TransferEventType::ChunkAckReceived},
                             ViolationCase{"OFFERED/S/recv CHUNK_ACK", TransferState::Offered, TransferSide::Sender, TransferEventType::ChunkAckReceived},
                             // CHUNK is R-only, ACTIVE-only.
                             ViolationCase{"IDLE/R/recv CHUNK", TransferState::Idle, TransferSide::Receiver, TransferEventType::ChunkReceived},
                             ViolationCase{"OFFERED/R/recv CHUNK", TransferState::Offered, TransferSide::Receiver, TransferEventType::ChunkReceived},
                             // PAUSE only in ACTIVE.
                             ViolationCase{"IDLE/recv PAUSE", TransferState::Idle, TransferSide::Receiver, TransferEventType::PauseReceived},
                             ViolationCase{"PAUSED/recv PAUSE", TransferState::Paused, TransferSide::Receiver, TransferEventType::PauseReceived},
                             // RESUME only in PAUSED.
                             ViolationCase{"ACTIVE/recv RESUME", TransferState::Active, TransferSide::Sender, TransferEventType::ResumeReceived},
                             // FILE_ACCEPT / FILE_REJECT only in OFFERED on S.
                             ViolationCase{"ACTIVE/S/recv FILE_ACCEPT", TransferState::Active, TransferSide::Sender, TransferEventType::FileAcceptReceived},
                             ViolationCase{"OFFERED/R/recv FILE_ACCEPT", TransferState::Offered, TransferSide::Receiver, TransferEventType::FileAcceptReceived},
                             // RESUME_ACCEPT / RESUME_REJECT only in RESUME_PENDING on R.
                             ViolationCase{"ACTIVE/R/recv RESUME_ACCEPT", TransferState::Active, TransferSide::Receiver, TransferEventType::ResumeAcceptReceived},
                             // RESUME_REQUEST only in IDLE on S.
                             ViolationCase{"ACTIVE/S/recv RESUME_REQUEST", TransferState::Active, TransferSide::Sender, TransferEventType::ResumeRequestReceived},
                             // COMPLETE only in ACTIVE on R.
                             ViolationCase{"PAUSED/R/recv COMPLETE", TransferState::Paused, TransferSide::Receiver, TransferEventType::CompleteReceived},
                             // CANCEL in OFFERED: removed from FSM by design; must be a violation.
                             ViolationCase{"OFFERED/S/recv CANCEL", TransferState::Offered, TransferSide::Sender, TransferEventType::CancelReceived},
                             ViolationCase{"OFFERED/R/user cancel", TransferState::Offered, TransferSide::Receiver, TransferEventType::UserCancel},
                             // Sender must never be in RESUME_PENDING.
                             ViolationCase{"RESUME_PENDING/S/recv RESUME_ACCEPT", TransferState::ResumePending, TransferSide::Sender, TransferEventType::ResumeAcceptReceived}));

// ---------------------------------------------------------------------------
// 3. SessionClosing{reason} mapping from PROTOCOL.md §States / §Transitions
//
// UserClosed  -> CANCELLED (user chose to stop; not an error).
// Any other   -> FAILED    (session died: timeout, violation, transport error).
//
// Receiver also gets KeepPart so the .part file and checkpoint survive.
// ---------------------------------------------------------------------------

struct SessionClosingCase
{
    const char* name;
    TransferState state;
    TransferSide side;
    SessionCloseReason reason;
    TransferState expected;
};

class SessionClosingTest : public ::testing::TestWithParam<SessionClosingCase>
{
};

TEST_P(SessionClosingTest, MapsReasonToState)
{
    const auto& c = GetParam();
    TransferEvent e{TransferEventType::SessionClosing};
    e.close_reason = c.reason;

    auto [state, effects] = handle(c.state, c.side, e);

    EXPECT_EQ(state, c.expected) << c.name;
    if (c.side == TransferSide::Receiver)
    {
        EXPECT_TRUE(has_effect(effects, TransferEffectType::KeepPart)) << c.name;
    }
    else
    {
        EXPECT_FALSE(has_effect(effects, TransferEffectType::KeepPart)) << c.name;
    }
}

INSTANTIATE_TEST_SUITE_P(
    SessionClosingMapping, SessionClosingTest,
    ::testing::Values(
        // UserClosed -> CANCELLED
        SessionClosingCase{"ACTIVE/S/UserClosed", TransferState::Active, TransferSide::Sender, SessionCloseReason::UserClosed, TransferState::Cancelled},
        SessionClosingCase{"ACTIVE/R/UserClosed", TransferState::Active, TransferSide::Receiver, SessionCloseReason::UserClosed, TransferState::Cancelled},
        SessionClosingCase{"PAUSED/R/UserClosed", TransferState::Paused, TransferSide::Receiver, SessionCloseReason::UserClosed, TransferState::Cancelled},
        SessionClosingCase{"RESUME_PENDING/R/UserClosed", TransferState::ResumePending, TransferSide::Receiver, SessionCloseReason::UserClosed, TransferState::Cancelled},

        // Any other reason -> FAILED
        SessionClosingCase{"ACTIVE/S/TransportError", TransferState::Active, TransferSide::Sender, SessionCloseReason::TransportError, TransferState::Failed},
        SessionClosingCase{"ACTIVE/R/PingTimeout", TransferState::Active, TransferSide::Receiver, SessionCloseReason::PingTimeout, TransferState::Failed},
        SessionClosingCase{"PAUSED/S/ProtocolViolation", TransferState::Paused, TransferSide::Sender, SessionCloseReason::ProtocolViolation, TransferState::Failed},
        SessionClosingCase{"RESUME_PENDING/R/TransportError", TransferState::ResumePending, TransferSide::Receiver, SessionCloseReason::TransportError, TransferState::Failed}));

// ---------------------------------------------------------------------------
// 4. Specific behaviours not covered by the tables above
// ---------------------------------------------------------------------------

// In-flight CHUNK / CHUNK_ACK after PAUSE are ignored, not violations.
// PROTOCOL.md §In-flight messages: "late CHUNK / CHUNK_ACK are ignored:
// no CHUNK_ACK is sent, progress is not updated."
TEST(TransferFsm, InFlightChunkInPausedIsIgnored)
{
    auto [state, effects] = handle(TransferState::Paused, TransferSide::Receiver, ev(TransferEventType::ChunkReceived));
    EXPECT_EQ(state, TransferState::Paused);
    EXPECT_TRUE(effects.empty());
}

TEST(TransferFsm, InFlightChunkAckInPausedIsIgnored)
{
    auto [state, effects] = handle(TransferState::Paused, TransferSide::Sender, ev(TransferEventType::ChunkAckReceived));
    EXPECT_EQ(state, TransferState::Paused);
    EXPECT_TRUE(effects.empty());
}

// Terminal states are terminal: no event changes them.
TEST(TransferFsm, TerminalStatesAreTerminal)
{
    for (auto s : {TransferState::Done, TransferState::Rejected, TransferState::Cancelled, TransferState::Failed})
    {
        for (auto e : {TransferEventType::UserAddFile, TransferEventType::ChunkReceived, TransferEventType::UserCancel, TransferEventType::SessionClosing,
                       TransferEventType::ResumeAcceptReceived})
        {
            auto [state, effects] = handle(s, TransferSide::Sender, ev(e));
            EXPECT_EQ(state, s);
            EXPECT_TRUE(effects.empty());
        }
    }
}

// ERROR with PROTOCOL_VIOLATION closes the session; other errors do not.
// PROTOCOL.md §Special messages: "Any non-terminal -> FAILED.
// PROTOCOL_VIOLATION also emits CloseSession."
TEST(TransferFsm, ActiveErrorProtocolViolationClosesSession)
{
    TransferEvent e{TransferEventType::ErrorReceived};
    e.error_code = ReasonCode::ProtocolViolation;
    auto [state, effects] = handle(TransferState::Active, TransferSide::Sender, e);
    EXPECT_EQ(state, TransferState::Failed);
    EXPECT_TRUE(has_effect(effects, TransferEffectType::CloseSession));
}

TEST(TransferFsm, ActiveErrorNonViolationDoesNotCloseSession)
{
    TransferEvent e{TransferEventType::ErrorReceived};
    e.error_code = ReasonCode::DiskFull;
    auto [state, effects] = handle(TransferState::Active, TransferSide::Sender, e);
    EXPECT_EQ(state, TransferState::Failed);
    EXPECT_FALSE(has_effect(effects, TransferEffectType::CloseSession));
}

// KeepPart is receiver-only: sender has no .part to keep.
TEST(TransferFsm, KeepPartIsReceiverOnly)
{
    // Receiver cancels in ACTIVE -> KeepPart.
    auto [r_state, r_effects] = handle(TransferState::Active, TransferSide::Receiver, ev(TransferEventType::UserCancel));
    EXPECT_EQ(r_state, TransferState::Cancelled);
    EXPECT_TRUE(has_effect(r_effects, TransferEffectType::KeepPart));

    // Sender cancels in ACTIVE -> no KeepPart.
    auto [s_state, s_effects] = handle(TransferState::Active, TransferSide::Sender, ev(TransferEventType::UserCancel));
    EXPECT_EQ(s_state, TransferState::Cancelled);
    EXPECT_FALSE(has_effect(s_effects, TransferEffectType::KeepPart));
}

} // namespace
