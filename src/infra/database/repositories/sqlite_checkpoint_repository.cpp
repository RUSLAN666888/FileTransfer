#include "infra/database/repositories/sqlite_checkpoint_repository.h"
#include "infra/database/repositories/sqlite_repository_utils.h"

#include <limits>

namespace infra
{
using namespace sqlite_detail;

Result<void> SqliteCheckpointRepository::save(const CheckpointRecord& c)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    if (c.file_size > static_cast<std::uint64_t>(std::numeric_limits<sqlite3_int64>::max()) || c.chunk_offset > c.file_size)
        return Error{"checkpoint size or offset is out of range"};
    sqlite3* db = database_.native_handle();
    Statement s(db, "INSERT INTO checkpoints(transfer_id,file_size,chunk_offset,updated_at) VALUES(?,?,?,?) "
                    "ON CONFLICT(transfer_id) DO UPDATE SET file_size=excluded.file_size, "
                    "chunk_offset=excluded.chunk_offset, updated_at=excluded.updated_at");
    if (!s.prepared())
        return error(db, "cannot prepare checkpoint save", s.code());
    auto b = bind_ok(db, bind_text(s.get(), 1, c.transfer_id.to_string()), "cannot bind transfer ID");
    if (!b)
        return b.error();
    sqlite3_bind_int64(s.get(), 2, static_cast<sqlite3_int64>(c.file_size));
    sqlite3_bind_int64(s.get(), 3, static_cast<sqlite3_int64>(c.chunk_offset));
    sqlite3_bind_int64(s.get(), 4, c.updated_at);
    return step_done(db, s, "cannot save checkpoint");
}

Result<std::optional<CheckpointRecord>> SqliteCheckpointRepository::find(const domain::TransferId& id) const
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    sqlite3* db = database_.native_handle();
    Statement s(db, "SELECT transfer_id,file_size,chunk_offset,updated_at FROM checkpoints WHERE transfer_id=?");
    if (!s.prepared())
        return error(db, "cannot prepare checkpoint lookup", s.code());
    bind_text(s.get(), 1, id.to_string());
    const int rc = s.step();
    if (rc == SQLITE_DONE)
        return std::optional<CheckpointRecord>{};
    if (rc != SQLITE_ROW)
        return error(db, "cannot read checkpoint", rc);
    auto parsed = domain::TransferId::from_string(column_text(s.get(), 0));
    if (!parsed)
        return parsed.error();
    CheckpointRecord c{parsed.value(), static_cast<std::uint64_t>(sqlite3_column_int64(s.get(), 1)), static_cast<std::uint64_t>(sqlite3_column_int64(s.get(), 2)),
                       sqlite3_column_int64(s.get(), 3)};
    return std::optional<CheckpointRecord>{c};
}

Result<std::vector<CheckpointRecord>> SqliteCheckpointRepository::list() const
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    sqlite3* db = database_.native_handle();
    Statement s(db, "SELECT transfer_id,file_size,chunk_offset,updated_at FROM checkpoints ORDER BY updated_at,transfer_id");
    if (!s.prepared())
        return error(db, "cannot prepare checkpoint list", s.code());
    std::vector<CheckpointRecord> out;
    int rc;
    while ((rc = s.step()) == SQLITE_ROW)
    {
        auto id = domain::TransferId::from_string(column_text(s.get(), 0));
        if (!id)
            return id.error();
        out.push_back({id.value(), static_cast<std::uint64_t>(sqlite3_column_int64(s.get(), 1)), static_cast<std::uint64_t>(sqlite3_column_int64(s.get(), 2)),
                       sqlite3_column_int64(s.get(), 3)});
    }
    if (rc != SQLITE_DONE)
        return error(db, "cannot list checkpoints", rc);
    return out;
}

Result<void> SqliteCheckpointRepository::remove(const domain::TransferId& id)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    sqlite3* db = database_.native_handle();
    Statement s(db, "DELETE FROM checkpoints WHERE transfer_id=?");
    if (!s.prepared())
        return error(db, "cannot prepare checkpoint removal", s.code());
    bind_text(s.get(), 1, id.to_string());
    return step_done(db, s, "cannot remove checkpoint");
}

} // namespace infra
