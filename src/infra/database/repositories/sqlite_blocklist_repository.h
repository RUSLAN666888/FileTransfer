#ifndef INFRA_DATABASE_SQLITE_BLOCKLIST_REPOSITORY_H
#define INFRA_DATABASE_SQLITE_BLOCKLIST_REPOSITORY_H

#include "infra/database/database.h"
#include "infra/database/repositories/i_blocklist_repository.h"

namespace infra
{

class SqliteBlocklistRepository final : public IBlocklistRepository
{
  public:
    explicit SqliteBlocklistRepository(Database& database) : database_(database) {}
    Result<void> add(const BlocklistRecord& record) override;
    Result<bool> contains(const domain::PeerId& peer_id) const override;
    Result<std::optional<BlocklistRecord>> find(const domain::PeerId& peer_id) const override;
    Result<std::vector<BlocklistRecord>> list() const override;
    Result<void> remove(const domain::PeerId& peer_id) override;

  private:
    Database& database_;
};

} // namespace infra

#endif
