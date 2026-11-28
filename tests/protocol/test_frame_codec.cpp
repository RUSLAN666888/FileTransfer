#include "protocol/frame_codec.h"
#include <gtest/gtest.h>
#include <vector>

using namespace protocol;

TEST(FrameCodec, RoundTrip)
{
    FrameCodec::Frame f{};
    f.type = MessageType::Chunk;
    f.transfer_id[0] = 0xAB;
    f.nonce[0] = 0x01;
    f.payload = {1, 2, 3, 4};
    f.tag[0] = 0xFF;

    auto enc = FrameCodec::encode(f);
    ASSERT_TRUE(enc);

    auto dec = FrameCodec::decode(enc.value());
    ASSERT_TRUE(dec);
    EXPECT_EQ(dec.value(), f);
}

TEST(FrameCodec, EmptyPayload)
{
    FrameCodec::Frame f{};
    f.type = MessageType::Ping;
    auto enc = FrameCodec::encode(f);
    ASSERT_TRUE(enc);
    auto dec = FrameCodec::decode(enc.value());
    ASSERT_TRUE(dec);
    EXPECT_EQ(dec.value().type, MessageType::Ping);
    EXPECT_TRUE(dec.value().payload.empty());
}

TEST(FrameCodec, UnknownVersionRejected)
{
    FrameCodec::Frame f{};
    f.type = MessageType::Ping;
    auto enc = FrameCodec::encode(f);
    ASSERT_TRUE(enc);
    auto bytes = enc.value();
    bytes[0] = 0x02;
    EXPECT_FALSE(FrameCodec::decode(bytes));
}

TEST(FrameCodec, UnknownTypeRejected)
{
    FrameCodec::Frame f{};
    f.type = MessageType::Ping;
    auto enc = FrameCodec::encode(f);
    ASSERT_TRUE(enc);
    auto bytes = enc.value();
    bytes[5] = 0x7F;
    EXPECT_FALSE(FrameCodec::decode(bytes));
}

TEST(FrameCodec, TruncatedRejected)
{
    FrameCodec::Frame f{};
    f.type = MessageType::Ping;
    auto enc = FrameCodec::encode(f);
    ASSERT_TRUE(enc);
    auto bytes = enc.value();
    bytes.pop_back();
    EXPECT_FALSE(FrameCodec::decode(bytes));
}

TEST(FrameCodec, LengthMismatchRejected)
{
    FrameCodec::Frame f{};
    f.type = MessageType::Ping;
    auto enc = FrameCodec::encode(f);
    ASSERT_TRUE(enc);
    auto bytes = enc.value();
    bytes.push_back(0x00);
    EXPECT_FALSE(FrameCodec::decode(bytes));
}
