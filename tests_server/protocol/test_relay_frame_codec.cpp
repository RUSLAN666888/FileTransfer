#include <gtest/gtest.h>

#include "protocol/relay_frame_codec.h"

using namespace protocol;
using namespace domain;

TEST(RelayFrameCodec, EncodeDecodeRoundTripControlNoPayload)
{
    RelayFrameCodec::Frame f{RelayMessageType::RelayPing, {}};
    auto enc = RelayFrameCodec::encode(f);
    ASSERT_TRUE(enc.has_value());
    const auto& bytes = enc.value();
    ASSERT_EQ(bytes.size(), RelayFrameCodec::kHeaderSize);
    EXPECT_EQ(bytes[0], 1);    // version
    EXPECT_EQ(bytes[1], 0x04); // RelayPing
    EXPECT_EQ(bytes[2], 0);
    EXPECT_EQ(bytes[3], 0); // length BE = 0
    EXPECT_EQ(bytes[4], 0);
    EXPECT_EQ(bytes[5], 0);

    auto dec = RelayFrameCodec::decode(bytes);
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec.value(), f);
}

TEST(RelayFrameCodec, EncodeDecodeRoundTripWithPayload)
{
    RelayFrameCodec::Frame f{RelayMessageType::Register, {1, 2, 3, 4, 5}};
    auto enc = RelayFrameCodec::encode(f);
    ASSERT_TRUE(enc.has_value());
    const auto& bytes = enc.value();
    ASSERT_EQ(bytes.size(), RelayFrameCodec::kHeaderSize + 5);
    EXPECT_EQ(bytes[0], 1);
    EXPECT_EQ(bytes[1], 0x01);
    EXPECT_EQ(bytes[2], 0);
    EXPECT_EQ(bytes[3], 0);
    EXPECT_EQ(bytes[4], 0);
    EXPECT_EQ(bytes[5], 5); // length BE = 5

    auto dec = RelayFrameCodec::decode(bytes);
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec.value(), f);
}

TEST(RelayFrameCodec, RejectsUnknownVersion)
{
    std::vector<std::uint8_t> bytes = {2, 0x04, 0, 0, 0, 0};
    auto r = RelayFrameCodec::decode(bytes);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, RejectsUnknownType)
{
    std::vector<std::uint8_t> bytes = {1, 0x7F, 0, 0, 0, 0};
    auto r = RelayFrameCodec::decode(bytes);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, RejectsSessionTypeOnRelayHop)
{
    // 0x40+ is session space, must not appear on the relay hop.
    std::vector<std::uint8_t> bytes = {1, 0x40, 0, 0, 0, 0};
    auto r = RelayFrameCodec::decode(bytes);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, RejectsControlPayloadOverLimitOnEncode)
{
    RelayFrameCodec::Frame f{RelayMessageType::Register, std::vector<std::uint8_t>(RelayFrameCodec::kMaxControlPayload + 1, 0)};
    auto r = RelayFrameCodec::encode(f);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, RejectsDataPayloadOverLimitOnEncode)
{
    RelayFrameCodec::Frame f{RelayMessageType::PipeData, std::vector<std::uint8_t>(RelayFrameCodec::kMaxDataPayload + 1, 0)};
    auto r = RelayFrameCodec::encode(f);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, RejectsDeclaredLengthOverLimitBeforeReadingPayload)
{
    // Control type with length = 5000 (limit 4096), payload absent.
    std::vector<std::uint8_t> bytes = {1, 0x01, 0, 0, 0x13, 0x88}; // 5000
    auto r = RelayFrameCodec::decode(bytes);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, RejectsTruncatedHeader)
{
    std::vector<std::uint8_t> bytes = {1, 0x04};
    auto r = RelayFrameCodec::decode(bytes);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, RejectsTruncatedPayload)
{
    // Claims 10 bytes payload, has 3.
    std::vector<std::uint8_t> bytes = {1, 0x01, 0, 0, 0, 10, 1, 2, 3};
    auto r = RelayFrameCodec::decode(bytes);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, RejectsTrailingBytesAfterFrame)
{
    // length = 1, but 2 payload bytes present: buffer must contain exactly one frame.
    RelayFrameCodec::Frame f{RelayMessageType::Register, {0xAA}};
    auto enc = RelayFrameCodec::encode(f);
    ASSERT_TRUE(enc.has_value());
    auto bytes = enc.value();
    bytes.push_back(0xBB);
    auto r = RelayFrameCodec::decode(bytes);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, RejectsEmptyBuffer)
{
    std::vector<std::uint8_t> bytes;
    auto r = RelayFrameCodec::decode(bytes);
    EXPECT_FALSE(r.has_value());
}

TEST(RelayFrameCodec, MaxControlPayloadRoundTrips)
{
    RelayFrameCodec::Frame f{RelayMessageType::Error, std::vector<std::uint8_t>(RelayFrameCodec::kMaxControlPayload, 0xAB)};
    auto enc = RelayFrameCodec::encode(f);
    ASSERT_TRUE(enc.has_value());
    auto dec = RelayFrameCodec::decode(enc.value());
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec.value(), f);
}

TEST(RelayFrameCodec, MaxDataPayloadRoundTrips)
{
    RelayFrameCodec::Frame f{RelayMessageType::PipeData, std::vector<std::uint8_t>(RelayFrameCodec::kMaxDataPayload, 0xCD)};
    auto enc = RelayFrameCodec::encode(f);
    ASSERT_TRUE(enc.has_value());
    auto dec = RelayFrameCodec::decode(enc.value());
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec.value(), f);
}

TEST(RelayFrameCodec, BigEndianLength)
{
    // 0x00010203 = 66051 bytes payload, fits in data limit.
    RelayFrameCodec::Frame f{RelayMessageType::PipeData, std::vector<std::uint8_t>(0x00010203, 0)};
    auto enc = RelayFrameCodec::encode(f);
    ASSERT_TRUE(enc.has_value());
    const auto& bytes = enc.value();
    EXPECT_EQ(bytes[2], 0x00);
    EXPECT_EQ(bytes[3], 0x01);
    EXPECT_EQ(bytes[4], 0x02);
    EXPECT_EQ(bytes[5], 0x03);
}

// --- relay_message_type_from_wire -----------------------------------------

TEST(RelayMessageType, FromWireKnownTypes)
{
    EXPECT_EQ(relay_message_type_from_wire(0x01), RelayMessageType::Register);
    EXPECT_EQ(relay_message_type_from_wire(0x04), RelayMessageType::RelayPing);
    EXPECT_EQ(relay_message_type_from_wire(0x10), RelayMessageType::RendezvousRequest);
    EXPECT_EQ(relay_message_type_from_wire(0x16), RelayMessageType::PipeClose);
    EXPECT_EQ(relay_message_type_from_wire(0x20), RelayMessageType::PipeData);
}

TEST(RelayMessageType, FromWireUnknownReturnsNullopt)
{
    EXPECT_FALSE(relay_message_type_from_wire(0x00).has_value());
    EXPECT_FALSE(relay_message_type_from_wire(0x06).has_value());
    EXPECT_FALSE(relay_message_type_from_wire(0x1F).has_value());
    EXPECT_FALSE(relay_message_type_from_wire(0x3F).has_value());
    EXPECT_FALSE(relay_message_type_from_wire(0x40).has_value());
    EXPECT_FALSE(relay_message_type_from_wire(0xFF).has_value());
}
