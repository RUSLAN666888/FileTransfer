#include "protocol/discovery_packet.h"

#include "infra/crypto/sodium_crypto.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace
{

struct DiscoveryPacketTest : ::testing::Test
{
    infra::SodiumCrypto crypto;
    infra::Keypair identity{};
    protocol::DiscoveryPacket::Data packet{};

    void SetUp() override
    {
        crypto.ed25519Keypair(identity.public_key.data(), identity.private_key.data());

        std::array<std::uint8_t, infra::ICrypto::kSha256Bytes> hash{};
        crypto.sha256(hash.data(), identity.public_key.data(), identity.public_key.size());

        packet.peer_id = domain::PeerId::from_sha256_truncated(hash);
        packet.public_key = identity.public_key;
        packet.listening_tcp_port = 45892;
        packet.timestamp = 1'735'689'600;
        packet.sequence_number = 42;
    }

    std::vector<std::uint8_t> encode_packet()
    {
        auto encoded = protocol::DiscoveryPacket::encode(packet, identity, crypto);
        EXPECT_TRUE(encoded) << (encoded ? "" : encoded.error().message);
        return encoded ? encoded.value() : std::vector<std::uint8_t>{};
    }
};

} // namespace

TEST_F(DiscoveryPacketTest, EncodedPacketHasExpectedSizeAndHeader)
{
    const auto encoded = encode_packet();
    ASSERT_EQ(encoded.size(), protocol::DiscoveryPacket::kPacketSize);
    EXPECT_EQ(encoded[0], protocol::DiscoveryPacket::kVersion);
    EXPECT_EQ(encoded[1], static_cast<std::uint8_t>(protocol::DiscoveryPacket::kLength & 0xFF));
    EXPECT_EQ(encoded[2], static_cast<std::uint8_t>(protocol::DiscoveryPacket::kLength >> 8));
}

TEST_F(DiscoveryPacketTest, EncodeDecodeAndVerifyRoundTrip)
{
    const auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());

    auto decoded = protocol::DiscoveryPacket::decode(encoded);
    ASSERT_TRUE(decoded) << decoded.error().message;
    EXPECT_EQ(decoded.value().peer_id, packet.peer_id);
    EXPECT_EQ(decoded.value().public_key, packet.public_key);
    EXPECT_EQ(decoded.value().listening_tcp_port, packet.listening_tcp_port);
    EXPECT_EQ(decoded.value().timestamp, packet.timestamp);
    EXPECT_EQ(decoded.value().sequence_number, packet.sequence_number);
    EXPECT_TRUE(decoded.value().verify(crypto));
}

TEST_F(DiscoveryPacketTest, DecodeRejectsPacketShorterThanHeader)
{
    const auto decoded = protocol::DiscoveryPacket::decode({1, 0});
    EXPECT_FALSE(decoded);
}

TEST_F(DiscoveryPacketTest, DecodeRejectsUnknownVersion)
{
    auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());
    encoded[0] = 2;

    const auto decoded = protocol::DiscoveryPacket::decode(encoded);
    EXPECT_FALSE(decoded);
    EXPECT_NE(decoded.error().message.find("version"), std::string::npos);
}

TEST_F(DiscoveryPacketTest, DecodeRejectsInvalidLengthField)
{
    auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());
    encoded[1] ^= 0x01;

    const auto decoded = protocol::DiscoveryPacket::decode(encoded);
    EXPECT_FALSE(decoded);
    EXPECT_NE(decoded.error().message.find("length"), std::string::npos);
}

TEST_F(DiscoveryPacketTest, DecodeRejectsTruncatedPacket)
{
    auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());
    encoded.pop_back();

    const auto decoded = protocol::DiscoveryPacket::decode(encoded);
    EXPECT_FALSE(decoded);
    EXPECT_NE(decoded.error().message.find("size mismatch"), std::string::npos);
}

TEST_F(DiscoveryPacketTest, DecodeRejectsPacketWithTrailingBytes)
{
    auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());
    encoded.push_back(0);

    const auto decoded = protocol::DiscoveryPacket::decode(encoded);
    EXPECT_FALSE(decoded);
}

TEST_F(DiscoveryPacketTest, EncodeRejectsZeroTcpPort)
{
    packet.listening_tcp_port = 0;
    const auto encoded = protocol::DiscoveryPacket::encode(packet, identity, crypto);
    EXPECT_FALSE(encoded);
}

TEST_F(DiscoveryPacketTest, DecodeRejectsZeroTcpPort)
{
    auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());
    const auto port_offset = 3 + protocol::DiscoveryPacket::kPeerIdSize + protocol::DiscoveryPacket::kPublicKeySize;
    encoded[port_offset] = 0;
    encoded[port_offset + 1] = 0;

    const auto decoded = protocol::DiscoveryPacket::decode(encoded);
    EXPECT_FALSE(decoded);
}

TEST_F(DiscoveryPacketTest, VerifyRejectsModifiedSignedField)
{
    auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());

    // Change the TCP port without updating the signature.
    encoded[3 + protocol::DiscoveryPacket::kPeerIdSize + protocol::DiscoveryPacket::kPublicKeySize] ^= 0x01;

    auto decoded = protocol::DiscoveryPacket::decode(encoded);
    ASSERT_TRUE(decoded);
    EXPECT_FALSE(decoded.value().verify(crypto));
}

TEST_F(DiscoveryPacketTest, VerifyRejectsModifiedSignature)
{
    auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());
    encoded.back() ^= 0x80;

    auto decoded = protocol::DiscoveryPacket::decode(encoded);
    ASSERT_TRUE(decoded);
    EXPECT_FALSE(decoded.value().verify(crypto));
}

TEST_F(DiscoveryPacketTest, VerifyRejectsPeerIdNotDerivedFromPublicKey)
{
    auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());

    // The PeerId is changed while the signature remains untouched.
    encoded[3] ^= 0x01;

    auto decoded = protocol::DiscoveryPacket::decode(encoded);
    ASSERT_TRUE(decoded);
    EXPECT_FALSE(decoded.value().verify(crypto));
}

TEST_F(DiscoveryPacketTest, VerifyRejectsPublicKeyNotMatchingPeerId)
{
    auto encoded = encode_packet();
    ASSERT_FALSE(encoded.empty());

    // Replace the public key with another valid Ed25519 public key.
    infra::Keypair other{};
    crypto.ed25519Keypair(other.public_key.data(), other.private_key.data());
    const auto public_key_offset = 3 + protocol::DiscoveryPacket::kPeerIdSize;
    std::copy(other.public_key.begin(), other.public_key.end(), encoded.begin() + static_cast<std::ptrdiff_t>(public_key_offset));

    auto decoded = protocol::DiscoveryPacket::decode(encoded);
    ASSERT_TRUE(decoded);
    EXPECT_FALSE(decoded.value().verify(crypto));
}
