#ifndef INFRA_DATABASE_SQLITE_REPOSITORY_UTILS_H
#define INFRA_DATABASE_SQLITE_REPOSITORY_UTILS_H

#include "infra/database/database.h"

#include <sqlite3.h>

#include <string>
#include <string_view>

namespace infra::sqlite_detail
{

class Statement final
{
  public:
    Statement(sqlite3* db, const char* sql) : db_(db) { rc_ = sqlite3_prepare_v2(db, sql, -1, &statement_, nullptr); }
    ~Statement()
    {
        if (statement_)
            sqlite3_finalize(statement_);
    }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    bool prepared() const { return rc_ == SQLITE_OK; }
    int code() const { return rc_; }
    sqlite3_stmt* get() const { return statement_; }
    int step() { return sqlite3_step(statement_); }
    int finish()
    {
        sqlite3_stmt* s = statement_;
        statement_ = nullptr;
        return s ? sqlite3_finalize(s) : SQLITE_OK;
    }

  private:
    sqlite3* db_ = nullptr;
    sqlite3_stmt* statement_ = nullptr;
    int rc_ = SQLITE_ERROR;
};

inline Error error(sqlite3* db, const std::string& context, int rc)
{
    const char* detail = db ? sqlite3_errmsg(db) : sqlite3_errstr(rc);
    return Error{context + ": " + (detail ? detail : "unknown SQLite error")};
}

inline Result<void> ensure_open(const Database& database)
{
    if (!database.is_open())
        return Error{"database is closed"};
    return {};
}

inline int bind_text(sqlite3_stmt* s, int index, std::string_view value) { return sqlite3_bind_text(s, index, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT); }

inline std::string column_text(sqlite3_stmt* s, int column)
{
    const auto* data = sqlite3_column_text(s, column);
    const int size = sqlite3_column_bytes(s, column);
    return data ? std::string(reinterpret_cast<const char*>(data), static_cast<std::size_t>(size)) : std::string{};
}

inline Result<void> bind_ok(sqlite3* db, int rc, const char* context)
{
    if (rc != SQLITE_OK)
        return error(db, context, rc);
    return {};
}

inline Result<void> step_done(sqlite3* db, Statement& statement, const char* context)
{
    const int rc = statement.step();
    if (rc != SQLITE_DONE)
        return error(db, context, rc);
    const int finish_rc = statement.finish();
    if (finish_rc != SQLITE_OK)
        return error(db, context, finish_rc);
    return {};
}

} // namespace infra::sqlite_detail

#endif
