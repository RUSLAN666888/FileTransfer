#ifndef PROTOCOL_DISCOVERY_PACKET_H
#define PROTOCOL_DISCOVERY_PACKET_H

#include "domain/value/peer_id.h"
#include "infra/crypto/i_crypto.h"
#include "infra/crypto/keypair.h"
#include "infra/result.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace protocol
{

/// @brief Signed LAN discovery packet.
///
/// Wire format (all multi-byte integers are little-endian):
///   [u8 version][u16 length][u8 peer_id[16]][u8 public_key[32]]
///   [u16 listening_tcp_port][u64 timestamp][u64 sequence_number]
///   [u8 signature[64]]
///
/// `length` is the number of bytes following the three-byte header.
/// The Ed25519 signature covers every byte before the signature field,
/// including the version and length fields.
class DiscoveryPacket
{
  public:
    static constexpr std::uint8_t kVersion = 1;

    static constexpr std::size_t kHeaderSize = 1 + 2;
    static constexpr std::size_t kPeerIdSize = domain::PeerId::kRawBytes;
    static constexpr std::size_t kPublicKeySize = infra::ICrypto::kEd25519PublicKeyBytes;
    static constexpr std::size_t kTcpPortSize = 2;
    static constexpr std::size_t kTimestampSize = 8;
    static constexpr std::size_t kSequenceNumberSize = 8;
    static constexpr std::size_t kSignatureSize = infra::ICrypto::kEd25519SignatureBytes;

    static constexpr std::size_t kSignedSize = kHeaderSize + kPeerIdSize + kPublicKeySize + kTcpPortSize + kTimestampSize + kSequenceNumberSize;
    static constexpr std::size_t kLength = kSignedSize - kHeaderSize + kSignatureSize;
    static constexpr std::size_t kPacketSize = kHeaderSize + kLength;

    struct Data
    {
        domain::PeerId peer_id;
        std::array<std::uint8_t, kPublicKeySize> public_key{};
        std::uint16_t listening_tcp_port = 0;
        std::uint64_t timestamp = 0;
        std::uint64_t sequence_number = 0;
        std::array<std::uint8_t, kSignatureSize> signature{};

        /// @brief Verify the PeerId/public-key binding and Ed25519 signature.
        bool verify(infra::ICrypto& crypto) const;

        bool operator==(const Data&) const = default;
    };

    /// @brief Encode and sign a discovery packet.
    /// @details The supplied keypair is used only as the signing credential.
    ///          Ownership and consistency of the identity fields are managed
    ///          by the caller. The receiver validates the PeerId/public-key
    ///          binding and the signature in Data::verify().
    static infra::Result<std::vector<std::uint8_t>> encode(const Data& packet, const infra::Keypair& identity, infra::ICrypto& crypto);

    /// @brief Decode and structurally validate a wire packet.
    /// @details Signature and PeerId verification are deliberately separate;
    ///          call `verify()` after successful decoding.
    static infra::Result<Data> decode(const std::vector<std::uint8_t>& bytes);

  private:
    static std::vector<std::uint8_t> encode_signed_fields(const Data& packet);
};

} // namespace protocol

#endif
