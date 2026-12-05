#ifndef INFRA_DATABASE_DATABASE_H
#define INFRA_DATABASE_DATABASE_H

#include "infra/result.h"

#include <sqlite3.h>

#include <string>

namespace infra
{

/// @brief RAII owner of a single SQLite connection.
///
/// The connection is configured with foreign-key enforcement and WAL mode
/// (WAL is not available for SQLite in-memory databases).
class Database final
{
  public:
    Database() = default;
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    Database(Database&& other) noexcept;
    Database& operator=(Database&& other) noexcept;

    /// @brief Open or create a database at @p path.
    ///
    /// Passing ":memory:" creates a private in-memory database.
    /// Calling open() on an already-open instance returns an error.
    Result<void> open(const std::string& path);

    /// @brief Close the connection. Closing an already-closed instance succeeds.
    Result<void> close();

    bool is_open() const noexcept { return handle_ != nullptr; }

    /// @brief Borrow the native SQLite handle; nullptr when closed.
    /// The caller must not close this handle or let statements outlive Database.
    sqlite3* native_handle() noexcept { return handle_; }

  private:
    sqlite3* handle_ = nullptr;
};

} // namespace infra

#endif
