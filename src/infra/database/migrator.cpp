#include "infra/database/migrator.h"

#include <sqlite3.h>

#include <array>
#include <string>

namespace infra
{
namespace
{

struct Migration
{
    int version;
    const char* name;
    const char* sql;
};

constexpr std::array migrations{Migration{1, "initial schema",
                                          R"sql(
            CREATE TABLE peers (
                peer_id TEXT PRIMARY KEY NOT NULL,
                display_name TEXT NOT NULL,
                ed25519_public_key BLOB NOT NULL
                    CHECK (length(ed25519_public_key) = 32),
                noise_static_public_key BLOB NOT NULL
                    CHECK (length(noise_static_public_key) = 32),
                noise_key_signature BLOB NOT NULL
                    CHECK (length(noise_key_signature) = 64),
                trust_status TEXT NOT NULL
                    CHECK (trust_status IN ('unverified', 'trusted')),
                trust_method TEXT
                    CHECK (trust_method IN ('fingerprint', 'tofu')
                           OR trust_method IS NULL),
                created_at INTEGER NOT NULL,
                last_seen_at INTEGER,
                CHECK (
                    (trust_status = 'unverified' AND trust_method IS NULL)
                    OR
                    (trust_status = 'trusted' AND trust_method IS NOT NULL)
                )
            );

            CREATE TABLE checkpoints (
                transfer_id TEXT PRIMARY KEY NOT NULL,
                file_size INTEGER NOT NULL CHECK (file_size >= 0),
                chunk_offset INTEGER NOT NULL
                    CHECK (chunk_offset >= 0 AND chunk_offset <= file_size),
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE blocklist (
                peer_id TEXT PRIMARY KEY NOT NULL,
                blocked_at INTEGER NOT NULL,
                reason TEXT NOT NULL
            );

            CREATE TABLE history (
                history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                transfer_id TEXT NOT NULL UNIQUE,
                peer_id TEXT NOT NULL,
                direction TEXT NOT NULL
                    CHECK (direction IN ('incoming', 'outgoing')),
                file_name TEXT NOT NULL,
                file_size INTEGER NOT NULL CHECK (file_size >= 0),
                final_state TEXT NOT NULL
                    CHECK (final_state IN ('done', 'cancelled', 'failed')),
                started_at INTEGER NOT NULL,
                finished_at INTEGER NOT NULL
            );

            CREATE INDEX idx_history_finished_at ON history(finished_at);
            CREATE INDEX idx_history_peer_id ON history(peer_id);
            CREATE INDEX idx_history_final_state ON history(final_state);

            CREATE TABLE logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                level TEXT NOT NULL
                    CHECK (level IN ('info', 'warning', 'error', 'critical')),
                category TEXT NOT NULL,
                info TEXT NOT NULL
            );
        )sql"}};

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

    const std::string detail = message ? message : sqlite3_errmsg(db);
    sqlite3_free(message);
    return Error{context + ": " + detail};
}

Result<int> read_user_version(sqlite3* db)
{
    sqlite3_stmt* statement = nullptr;
    int rc = sqlite3_prepare_v2(db, "PRAGMA user_version", -1, &statement, nullptr);
    if (rc != SQLITE_OK)
        return sqlite_error(db, "cannot read database schema version", rc);

    rc = sqlite3_step(statement);
    if (rc != SQLITE_ROW)
    {
        const Error error = sqlite_error(db, "cannot read database schema version", rc);
        sqlite3_finalize(statement);
        return error;
    }

    const int version = sqlite3_column_int(statement, 0);
    rc = sqlite3_finalize(statement);
    if (rc != SQLITE_OK)
        return sqlite_error(db, "cannot finish reading database schema version", rc);

    return version;
}

class Transaction final
{
  public:
    explicit Transaction(sqlite3* db) : db_(db) {}
    ~Transaction()
    {
        if (active_)
            sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    }

    Result<void> begin()
    {
        auto result = execute(db_, "BEGIN IMMEDIATE", "cannot begin migration transaction");
        if (result)
            active_ = true;
        return result;
    }

    Result<void> commit()
    {
        auto result = execute(db_, "COMMIT", "cannot commit migration transaction");
        if (result)
            active_ = false;
        return result;
    }

  private:
    sqlite3* db_;
    bool active_ = false;
};

} // namespace

Result<void> Migrator::migrate(Database& database) const
{
    if (!database.is_open())
        return Error{"cannot migrate a closed database"};

    sqlite3* db = database.native_handle();
    auto current_result = read_user_version(db);
    if (!current_result)
        return current_result.error();

    int current_version = current_result.value();
    constexpr int latest_version = migrations.back().version;

    if (current_version < 0)
        return Error{"database schema version is invalid"};
    if (current_version > latest_version)
        return Error{"database schema is newer than this application supports"};

    for (const Migration& migration : migrations)
    {
        if (migration.version <= current_version)
            continue;

        if (migration.version != current_version + 1)
            return Error{"database migration sequence contains a version gap"};

        Transaction transaction(db);
        auto begin_result = transaction.begin();
        if (!begin_result)
            return begin_result.error();

        auto migration_result = execute(db, migration.sql, "cannot apply migration " + std::to_string(migration.version) + " (" + migration.name + ")");
        if (!migration_result)
            return migration_result.error();

        const std::string set_version = "PRAGMA user_version = " + std::to_string(migration.version);
        auto version_result = execute(db, set_version.c_str(), "cannot update database schema version");
        if (!version_result)
            return version_result.error();

        auto commit_result = transaction.commit();
        if (!commit_result)
            return commit_result.error();

        current_version = migration.version;
    }

    return {};
}

} // namespace infra
