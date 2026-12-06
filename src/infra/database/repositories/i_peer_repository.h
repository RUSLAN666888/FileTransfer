#ifndef INFRA_DATABASE_I_PEER_REPOSITORY_H
#define INFRA_DATABASE_I_PEER_REPOSITORY_H

#include "domain/value/peer_id.h"
#include "infra/result.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace infra
{

/// @brief Persisted trust state of a known peer.
enum class PeerTrustStatus
{
    Unverified,
    Trusted
};

/// @brief User-selected method used to trust a peer.
enum class PeerTrustMethod
{
    Fingerprint,
    Tofu
};

/// @brief Persistent public information about a known peer.
///
/// Private keys are deliberately absent; they belong to IKeystore.
struct PeerRecord
{
    domain::PeerId peer_id;
    std::string display_name;
    std::array<std::uint8_t, 32> ed25519_public_key{};
    std::array<std::uint8_t, 32> noise_static_public_key{};
    std::array<std::uint8_t, 64> noise_key_signature{};
    PeerTrustStatus trust_status = PeerTrustStatus::Unverified;
    std::optional<PeerTrustMethod> trust_method;
    std::int64_t created_at = 0;
    std::optional<std::int64_t> last_seen_at;

    bool operator==(const PeerRecord&) const = default;
};

/// @brief Storage operations for persistent peer records.
class IPeerRepository
{
  public:
    virtual ~IPeerRepository() = default;

    /// @brief Insert a new peer. Existing identities are never overwritten.
    virtual Result<void> insert(const PeerRecord& peer) = 0;

    /// @brief Find a peer by its stable identity.
    virtual Result<std::optional<PeerRecord>> find(const domain::PeerId& peer_id) const = 0;

    /// @brief Return all peers ordered by PeerId.
    virtual Result<std::vector<PeerRecord>> list() const = 0;

    /// @brief Update the last successful connection timestamp.
    virtual Result<void> update_last_seen(const domain::PeerId& peer_id, std::int64_t timestamp) = 0;

    /// @brief Record the user's trust decision without changing peer keys.
    virtual Result<void> set_trust(const domain::PeerId& peer_id, PeerTrustMethod method) = 0;

    /// @brief Replace the Noise static key and its Ed25519 signature.
    ///
    /// The caller must verify the signature using the stored Ed25519 key
    /// before calling this method. Only already-trusted peers may be updated.
    /// The trust state and stable Ed25519 identity are left unchanged.
    virtual Result<void> update_noise_key(const domain::PeerId& peer_id, const std::array<std::uint8_t, 32>& public_key, const std::array<std::uint8_t, 64>& signature) = 0;
};

} // namespace infra

#endif
