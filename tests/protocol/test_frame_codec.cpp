#include "protocol/frame_codec.h"

#include <gtest/gtest.h>

#include <vector>

namespace
{

using protocol::FrameCodec;
using protocol::MessageType;

FrameCodec::Frame make_frame(MessageType type, std::uint8_t tid_first, std::vector<std::uint8_t> payload)
{
    FrameCodec::Frame f{};
    f.type = type;
    f.transfer_id[0] = tid_first;
    f.payload = std::move(payload);
    return f;
}

} // namespace

// ---- Inner plaintext ----

TEST(FrameCodec, PlainRoundTrip)
{
    const auto frame = make_frame(MessageType::Chunk, 0xAB, {1, 2, 3, 4});

    auto enc = FrameCodec::encode_plain(frame);
    ASSERT_TRUE(enc) << enc.error().message;

    auto dec = FrameCodec::decode_plain(enc.value());
    ASSERT_TRUE(dec) << dec.error().message;

    EXPECT_EQ(dec.value(), frame);
}

TEST(FrameCodec, PlainRoundTripAllBytes)
{
    FrameCodec::Frame f{};
    f.type = MessageType::Chunk;
    for (std::size_t i = 0; i < f.transfer_id.size(); ++i)
        f.transfer_id[i] = static_cast<std::uint8_t>(0x10 + i);
    f.payload = {1, 2, 3, 4, 5};

    auto enc = FrameCodec::encode_plain(f);
    ASSERT_TRUE(enc);

    auto dec = FrameCodec::decode_plain(enc.value());
    ASSERT_TRUE(dec);
    EXPECT_EQ(dec.value(), f);
}

TEST(FrameCodec, PlainEmptyPayload)
{
    const auto frame = make_frame(MessageType::Ping, 0x00, {});

    auto enc = FrameCodec::encode_plain(frame);
    ASSERT_TRUE(enc);

    auto dec = FrameCodec::decode_plain(enc.value());
    ASSERT_TRUE(dec);
    EXPECT_EQ(dec.value().type, MessageType::Ping);
    EXPECT_TRUE(dec.value().payload.empty());
}

TEST(FrameCodec, PlainUnknownTypeRejected)
{
    std::vector<std::uint8_t> plain(1 + FrameCodec::kTransferIdSize, 0);
    plain[0] = 0x7F; // not in MessageType

    auto dec = FrameCodec::decode_plain(plain);
    EXPECT_FALSE(dec);
    EXPECT_NE(dec.error().message.find("unknown message type"), std::string::npos);
}

TEST(FrameCodec, PlainTooShortRejected)
{
    // One byte short of [type][transfer_id].
    std::vector<std::uint8_t> plain(1 + FrameCodec::kTransferIdSize - 1, 0);

    auto dec = FrameCodec::decode_plain(plain);
    EXPECT_FALSE(dec);
    EXPECT_NE(dec.error().message.find("too short"), std::string::npos);
}

// ---- Outer wire ----

TEST(FrameCodec, WireRoundTrip)
{
    const std::vector<std::uint8_t> ciphertext{0xDE, 0xAD, 0xBE, 0xEF};

    auto enc = FrameCodec::encode_wire(ciphertext);
    ASSERT_TRUE(enc) << enc.error().message;

    auto dec = FrameCodec::decode_wire(enc.value());
    ASSERT_TRUE(dec) << dec.error().message;

    EXPECT_EQ(dec.value(), ciphertext);
}

TEST(FrameCodec, WireRoundTripEmptyCiphertext)
{
    const std::vector<std::uint8_t> ciphertext{};

    auto enc = FrameCodec::encode_wire(ciphertext);
    ASSERT_TRUE(enc);

    auto dec = FrameCodec::decode_wire(enc.value());
    ASSERT_TRUE(dec);
    EXPECT_TRUE(dec.value().empty());
}

TEST(FrameCodec, WireUnknownVersionRejected)
{
    auto enc = FrameCodec::encode_wire({1, 2, 3});
    ASSERT_TRUE(enc);

    auto bytes = enc.value();
    bytes[0] = 0x02;

    auto dec = FrameCodec::decode_wire(bytes);
    EXPECT_FALSE(dec);
    EXPECT_NE(dec.error().message.find("unknown protocol version"), std::string::npos);
}

TEST(FrameCodec, WireTruncatedRejected)
{
    auto enc = FrameCodec::encode_wire({1, 2, 3, 4});
    ASSERT_TRUE(enc);

    auto bytes = enc.value();
    bytes.pop_back();

    auto dec = FrameCodec::decode_wire(bytes);
    EXPECT_FALSE(dec);
    EXPECT_NE(dec.error().message.find("length mismatch"), std::string::npos);
}

TEST(FrameCodec, WireLengthMismatchRejected)
{
    auto enc = FrameCodec::encode_wire({1, 2, 3});
    ASSERT_TRUE(enc);

    auto bytes = enc.value();
    bytes.push_back(0x00); // extra byte, length field not updated

    auto dec = FrameCodec::decode_wire(bytes);
    EXPECT_FALSE(dec);
    EXPECT_NE(dec.error().message.find("length mismatch"), std::string::npos);
}

TEST(FrameCodec, WireTooShortRejected)
{
    // Fewer bytes than [version][length].
    std::vector<std::uint8_t> bytes{1, 0, 0};

    auto dec = FrameCodec::decode_wire(bytes);
    EXPECT_FALSE(dec);
    EXPECT_NE(dec.error().message.find("too short"), std::string::npos);
}

TEST(FrameCodec, WireOversizedCiphertextRejected)
{
    std::vector<std::uint8_t> too_big(FrameCodec::kMaxNoiseMessageSize + 1, 0);

    auto enc = FrameCodec::encode_wire(too_big);
    EXPECT_FALSE(enc);
    EXPECT_NE(enc.error().message.find("65535"), std::string::npos);
}

TEST(FrameCodec, WireOversizedLengthInHeaderRejected)
{
    // Hand-crafted header: version 1, length 65536 (one over the limit),
    // no body. decode_wire must reject on the length check before
    // comparing against bytes.size().
    std::vector<std::uint8_t> bytes{
        1, 0x00, 0x00, 0x01, 0x00, // 65536 in LE
    };

    auto dec = FrameCodec::decode_wire(bytes);
    EXPECT_FALSE(dec);
}
