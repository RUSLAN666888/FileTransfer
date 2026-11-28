#include "protocol/message_type.h"
#include <gtest/gtest.h>

using namespace protocol;

TEST(MessageType, RoundTripAll)
{
    const MessageType all[] = {
        MessageType::Ping,       MessageType::Pong,          MessageType::Error,        MessageType::FileOffer,    MessageType::FileAccept,
        MessageType::FileReject, MessageType::Chunk,         MessageType::ChunkAck,     MessageType::Pause,        MessageType::Resume,
        MessageType::Cancel,     MessageType::ResumeRequest, MessageType::ResumeAccept, MessageType::ResumeReject, MessageType::Complete,
    };
    for (auto t : all)
    {
        EXPECT_EQ(message_type_from_wire(message_type_to_wire(t)), t);
    }
}

TEST(MessageType, UnknownWireValue)
{
    EXPECT_EQ(message_type_from_wire(0x00), std::nullopt);
    EXPECT_EQ(message_type_from_wire(0xFF), std::nullopt);
}

TEST(MessageType, SessionLevelIsPingPongOnly)
{
    EXPECT_TRUE(is_session_level(MessageType::Ping));
    EXPECT_TRUE(is_session_level(MessageType::Pong));
    EXPECT_FALSE(is_session_level(MessageType::Error));
}
