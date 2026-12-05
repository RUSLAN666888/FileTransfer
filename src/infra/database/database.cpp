#include "infra/database/database.h"

#include <utility>

namespace infra
{
namespace
{

Error sqlite_error(sqlite3* db, const std::string& context, int code)
{
    const char* message = db ? sqlite3_errmsg(db) : sqlite3_errstr(code);
    return Error{context + ": " + (message ? message : "unknown SQLite error")};
}

Result<void> execute(sqlite3* db, const char* sql, const std::string& context)
{
    char* message = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &message);
    if (rc == SQLITE_OK)
        return {};

    std::string detail = message ? message : sqlite3_errmsg(db);
    sqlite3_free(message);
    return Error{context + ": " + detail};
}

Result<std::string> query_text(sqlite3* db, const char* sql, const std::string& context)
{
    sqlite3_stmt* statement = nullptr;
    int rc = sqlite3_prepare_v2(db, sql, -1, &statement, nullptr);
    if (rc != SQLITE_OK)
        return sqlite_error(db, context, rc);

    rc = sqlite3_step(statement);
    if (rc != SQLITE_ROW)
    {
        const Error error = sqlite_error(db, context, rc);
        sqlite3_finalize(statement);
        return error;
    }

    const auto* value = sqlite3_column_text(statement, 0);
    std::string result = value ? reinterpret_cast<const char*>(value) : "";
    rc = sqlite3_finalize(statement);
    if (rc != SQLITE_OK)
        return sqlite_error(db, context, rc);
    return result;
}

bool is_memory_database(const std::string& path) { return path == ":memory:" || path.find("mode=memory") != std::string::npos; }

} // namespace

Database::~Database()
{
    if (handle_)
        sqlite3_close_v2(handle_);
}

Database::Database(Database&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}

Database& Database::operator=(Database&& other) noexcept
{
    if (this == &other)
        return *this;

    if (handle_)
        sqlite3_close_v2(handle_);
    handle_ = std::exchange(other.handle_, nullptr);
    return *this;
}

Result<void> Database::open(const std::string& path)
{
    if (is_open())
        return Error{"database is already open"};
    if (path.empty())
        return Error{"database path is empty"};

    sqlite3* db = nullptr;
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI;
    const int rc = sqlite3_open_v2(path.c_str(), &db, flags, nullptr);
    if (rc != SQLITE_OK)
    {
        const Error error = sqlite_error(db, "cannot open database '" + path + "'", rc);
        if (db)
            sqlite3_close_v2(db);
        return error;
    }

    // Keep ownership local until all connection setup has succeeded.
    auto fail = [&db](const Error& error) -> Result<void>
    {
        if (db)
            sqlite3_close_v2(db);
        db = nullptr;
        return error;
    };

    sqlite3_extended_result_codes(db, 1);
    sqlite3_busy_timeout(db, 5000);

    auto foreign_keys = execute(db, "PRAGMA foreign_keys = ON", "cannot enable foreign keys");
    if (!foreign_keys)
        return fail(foreign_keys.error());

    auto foreign_keys_value = query_text(db, "PRAGMA foreign_keys", "cannot verify foreign keys");
    if (!foreign_keys_value)
        return fail(foreign_keys_value.error());
    if (foreign_keys_value.value() != "1")
        return fail(Error{"SQLite foreign-key enforcement could not be enabled"});

    auto journal_mode = query_text(db, "PRAGMA journal_mode = WAL", "cannot set journal mode to WAL");
    if (!journal_mode)
        return fail(journal_mode.error());
    if (!is_memory_database(path) && journal_mode.value() != "wal")
        return fail(Error{"SQLite did not enable WAL mode (current mode: " + journal_mode.value() + ")"});

    handle_ = db;
    db = nullptr;
    return {};
}

Result<void> Database::close()
{
    if (!handle_)
        return {};

    const int rc = sqlite3_close(handle_);
    if (rc != SQLITE_OK)
        return sqlite_error(handle_, "cannot close database", rc);

    handle_ = nullptr;
    return {};
}

} // namespace infra
