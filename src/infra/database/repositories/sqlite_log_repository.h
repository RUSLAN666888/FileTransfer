#ifndef INFRA_DATABASE_SQLITE_LOG_REPOSITORY_H
#define INFRA_DATABASE_SQLITE_LOG_REPOSITORY_H

#include "infra/database/database.h"
#include "infra/database/repositories/i_log_repository.h"

namespace infra
{

class SqliteLogRepository final : public ILogRepository
{
  public:
    explicit SqliteLogRepository(Database& database) : database_(database) {}
    Result<std::int64_t> append(const LogRecord& record) override;
    Result<std::vector<LogRecord>> list(std::int64_t after_id = 0, std::size_t limit = 1000) const override;

  private:
    Database& database_;
};

} // namespace infra

#endif
