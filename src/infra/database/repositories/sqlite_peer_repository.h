#ifndef INFRA_DATABASE_SQLITE_PEER_REPOSITORY_H
#define INFRA_DATABASE_SQLITE_PEER_REPOSITORY_H

#include "infra/database/database.h"
#include "infra/database/repositories/i_peer_repository.h"

namespace infra
{

/// @brief SQLite implementation of IPeerRepository.
///
/// The referenced Database must outlive this repository and remain open while
/// repository methods are called.
class SqlitePeerRepository final : public IPeerRepository
{
  public:
    explicit SqlitePeerRepository(Database& database) : database_(database) {}

    Result<void> insert(const PeerRecord& peer) override;
    Result<std::optional<PeerRecord>> find(const domain::PeerId& peer_id) const override;
    Result<std::vector<PeerRecord>> list() const override;
    Result<void> update_last_seen(const domain::PeerId& peer_id, std::int64_t timestamp) override;
    Result<void> set_trust(const domain::PeerId& peer_id, PeerTrustMethod method) override;
    Result<void> update_noise_key(const domain::PeerId& peer_id, const std::array<std::uint8_t, 32>& public_key, const std::array<std::uint8_t, 64>& signature) override;

  private:
    Database& database_;
};

} // namespace infra

#endif
