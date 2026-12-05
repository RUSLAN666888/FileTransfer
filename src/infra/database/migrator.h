#ifndef INFRA_DATABASE_MIGRATOR_H
#define INFRA_DATABASE_MIGRATOR_H

#include "infra/database/database.h"

namespace infra
{

/// @brief Applies database schema migrations in version order.
class Migrator final
{
  public:
    /// @brief Apply all migrations not yet reflected by PRAGMA user_version.
    ///
    /// Each migration and its version update are committed atomically.
    Result<void> migrate(Database& database) const;
};

} // namespace infra

#endif
