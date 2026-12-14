
#include "protocol/discovery_packet.h"

#include <algorithm>

namespace protocol
{

namespace
{

void write_u16_le(std::uint8_t* out, std::uint16_t value)
{
    out[0] = static_cast<std::uint8_t>(value);
    out[1] = static_cast<std::uint8_t>(value >> 8);
}

std::uint16_t read_u16_le(const std::uint8_t* in) { return static_cast<std::uint16_t>(in[0]) | (static_cast<std::uint16_t>(in[1]) << 8); }

void write_u64_le(std::uint8_t* out, std::uint64_t value)
{
    for (std::size_t i = 0; i < 8; ++i)
        out[i] = static_cast<std::uint8_t>(value >> (i * 8));
}

std::uint64_t read_u64_le(const std::uint8_t* in)
{
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i)
        value |= static_cast<std::uint64_t>(in[i]) << (i * 8);
    return value;
}

} // namespace

std::vector<std::uint8_t> DiscoveryPacket::encode_signed_fields(const Data& packet)
{
    std::vector<std::uint8_t> out(kSignedSize);
    out[0] = kVersion;
    write_u16_le(out.data() + 1, static_cast<std::uint16_t>(kLength));

    std::size_t offset = kHeaderSize;
    std::copy(packet.peer_id.raw().begin(), packet.peer_id.raw().end(), out.begin() + static_cast<std::ptrdiff_t>(offset));
    offset += kPeerIdSize;
    std::copy(packet.public_key.begin(), packet.public_key.end(), out.begin() + static_cast<std::ptrdiff_t>(offset));
    offset += kPublicKeySize;
    write_u16_le(out.data() + offset, packet.listening_tcp_port);
    offset += kTcpPortSize;
    write_u64_le(out.data() + offset, packet.timestamp);
    offset += kTimestampSize;
    write_u64_le(out.data() + offset, packet.sequence_number);

    return out;
}

infra::Result<std::vector<std::uint8_t>> DiscoveryPacket::encode(const Data& packet, const infra::Keypair& identity, infra::ICrypto& crypto)
{
    if (packet.listening_tcp_port == 0)
        return infra::Error{"discovery TCP listening port must not be zero"};

    auto out = encode_signed_fields(packet);
    std::array<std::uint8_t, kSignatureSize> signature{};
    crypto.ed25519Sign(signature.data(), out.data(), out.size(), identity.private_key.data());
    out.insert(out.end(), signature.begin(), signature.end());
    return out;
}

infra::Result<DiscoveryPacket::Data> DiscoveryPacket::decode(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.size() < kHeaderSize)
        return infra::Error{"discovery packet too short for header"};

    if (bytes[0] != kVersion)
        return infra::Error{"unknown discovery protocol version"};

    const auto length = read_u16_le(bytes.data() + 1);
    if (length != kLength)
        return infra::Error{"invalid discovery packet length field"};

    if (bytes.size() != kPacketSize)
        return infra::Error{"discovery packet size mismatch"};

    Data packet{};
    std::size_t offset = kHeaderSize;

    std::array<std::uint8_t, kPeerIdSize> peer_id_bytes{};
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), kPeerIdSize, peer_id_bytes.begin());
    offset += kPeerIdSize;

    packet.peer_id = domain::PeerId::from_raw(peer_id_bytes);

    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), kPublicKeySize, packet.public_key.begin());
    offset += kPublicKeySize;
    packet.listening_tcp_port = read_u16_le(bytes.data() + offset);
    if (packet.listening_tcp_port == 0)
        return infra::Error{"discovery TCP listening port must not be zero"};
    offset += kTcpPortSize;
    packet.timestamp = read_u64_le(bytes.data() + offset);
    offset += kTimestampSize;
    packet.sequence_number = read_u64_le(bytes.data() + offset);
    offset += kSequenceNumberSize;
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), kSignatureSize, packet.signature.begin());

    return packet;
}

bool DiscoveryPacket::Data::verify(infra::ICrypto& crypto) const
{
    std::array<std::uint8_t, infra::ICrypto::kSha256Bytes> hash{};
    crypto.sha256(hash.data(), public_key.data(), public_key.size());
    if (domain::PeerId::from_sha256_truncated(hash) != peer_id)
        return false;

    const auto signed_fields = DiscoveryPacket::encode_signed_fields(*this);
    return crypto.ed25519Verify(signature.data(), signed_fields.data(), signed_fields.size(), public_key.data());
}

} // namespace protocol
