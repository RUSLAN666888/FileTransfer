#ifndef INFRA_DATABASE_SQLITE_CHECKPOINT_REPOSITORY_H
#define INFRA_DATABASE_SQLITE_CHECKPOINT_REPOSITORY_H

#include "infra/database/database.h"
#include "infra/database/repositories/i_checkpoint_repository.h"

namespace infra
{

class SqliteCheckpointRepository final : public ICheckpointRepository
{
  public:
    explicit SqliteCheckpointRepository(Database& database) : database_(database) {}
    Result<void> save(const CheckpointRecord& checkpoint) override;
    Result<std::optional<CheckpointRecord>> find(const domain::TransferId& id) const override;
    Result<std::vector<CheckpointRecord>> list() const override;
    Result<void> remove(const domain::TransferId& id) override;

  private:
    Database& database_;
};

} // namespace infra

#endif
