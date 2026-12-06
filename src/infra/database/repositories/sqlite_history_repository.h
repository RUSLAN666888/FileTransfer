#ifndef INFRA_DATABASE_SQLITE_HISTORY_REPOSITORY_H
#define INFRA_DATABASE_SQLITE_HISTORY_REPOSITORY_H

#include "infra/database/database.h"
#include "infra/database/repositories/i_history_repository.h"

namespace infra
{

class SqliteHistoryRepository final : public IHistoryRepository
{
  public:
    explicit SqliteHistoryRepository(Database& database) : database_(database) {}

    Result<std::int64_t> add(const HistoryRecord& record) override;
    Result<std::vector<HistoryRecord>> list(std::int64_t after_id = 0, std::size_t limit = 1000) const override;

  private:
    Database& database_;
};

} // namespace infra

#endif
