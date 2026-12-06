#include "infra/database/repositories/sqlite_log_repository.h"
#include "infra/database/repositories/sqlite_repository_utils.h"

#include <limits>

namespace infra
{
using namespace sqlite_detail;
namespace
{
const char* level_text(LogLevel v)
{
    switch (v)
    {
    case LogLevel::Info:
        return "info";
    case LogLevel::Warning:
        return "warning";
    case LogLevel::Error:
        return "error";
    case LogLevel::Critical:
        return "critical";
    }
    return "error";
}
Result<LogLevel> parse_level(const std::string& v)
{
    if (v == "info")
        return LogLevel::Info;
    if (v == "warning")
        return LogLevel::Warning;
    if (v == "error")
        return LogLevel::Error;
    if (v == "critical")
        return LogLevel::Critical;
    return Error{"invalid log level in database"};
}
} // namespace

Result<std::int64_t> SqliteLogRepository::append(const LogRecord& r)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    sqlite3* db = database_.native_handle();
    Statement s(db, "INSERT INTO logs(timestamp,level,category,info) VALUES(?,?,?,?)");
    if (!s.prepared())
        return error(db, "cannot prepare log insert", s.code());
    sqlite3_bind_int64(s.get(), 1, r.timestamp);
    bind_text(s.get(), 2, level_text(r.level));
    bind_text(s.get(), 3, r.category);
    bind_text(s.get(), 4, r.info);
    int rc = s.step();
    if (rc != SQLITE_DONE)
        return error(db, "cannot append log record", rc);
    const auto id = sqlite3_last_insert_rowid(db);
    rc = s.finish();
    if (rc != SQLITE_OK)
        return error(db, "cannot finish log insert", rc);
    return id;
}

Result<std::vector<LogRecord>> SqliteLogRepository::list(std::int64_t after_id, std::size_t limit) const
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    if (limit == 0)
        return std::vector<LogRecord>{};
    if (limit > static_cast<std::size_t>(std::numeric_limits<sqlite3_int64>::max()))
        return Error{"log query limit is out of range"};
    sqlite3* db = database_.native_handle();
    Statement s(db, "SELECT id,timestamp,level,category,info FROM logs WHERE id>? ORDER BY id LIMIT ?");
    if (!s.prepared())
        return error(db, "cannot prepare log query", s.code());
    sqlite3_bind_int64(s.get(), 1, after_id);
    sqlite3_bind_int64(s.get(), 2, static_cast<sqlite3_int64>(limit));
    std::vector<LogRecord> out;
    int rc;
    while ((rc = s.step()) == SQLITE_ROW)
    {
        auto level = parse_level(column_text(s.get(), 2));
        if (!level)
            return level.error();
        out.push_back({sqlite3_column_int64(s.get(), 0), sqlite3_column_int64(s.get(), 1), level.value(), column_text(s.get(), 3), column_text(s.get(), 4)});
    }
    if (rc != SQLITE_DONE)
        return error(db, "cannot read log records", rc);
    return out;
}

} // namespace infra
