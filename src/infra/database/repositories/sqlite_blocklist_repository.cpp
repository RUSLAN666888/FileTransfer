#include "infra/database/repositories/sqlite_blocklist_repository.h"
#include "infra/database/repositories/sqlite_repository_utils.h"

namespace infra
{
using namespace sqlite_detail;

Result<void> SqliteBlocklistRepository::add(const BlocklistRecord& r)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    sqlite3* db = database_.native_handle();
    Statement s(db, "INSERT INTO blocklist(peer_id,blocked_at,reason) VALUES(?,?,?)");
    if (!s.prepared())
        return error(db, "cannot prepare blocklist insert", s.code());
    bind_text(s.get(), 1, r.peer_id.to_base32());
    sqlite3_bind_int64(s.get(), 2, r.blocked_at);
    bind_text(s.get(), 3, r.reason);
    return step_done(db, s, "cannot add peer to blocklist");
}

Result<bool> SqliteBlocklistRepository::contains(const domain::PeerId& id) const
{
    auto record = find(id);
    if (!record)
        return record.error();
    return record.value().has_value();
}

Result<std::optional<BlocklistRecord>> SqliteBlocklistRepository::find(const domain::PeerId& id) const
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    sqlite3* db = database_.native_handle();
    Statement s(db, "SELECT peer_id,blocked_at,reason FROM blocklist WHERE peer_id=?");
    if (!s.prepared())
        return error(db, "cannot prepare blocklist lookup", s.code());
    bind_text(s.get(), 1, id.to_base32());
    int rc = s.step();
    if (rc == SQLITE_DONE)
        return std::optional<BlocklistRecord>{};
    if (rc != SQLITE_ROW)
        return error(db, "cannot read blocklist entry", rc);
    auto peer = domain::PeerId::from_base32(column_text(s.get(), 0));
    if (!peer)
        return peer.error();
    return std::optional<BlocklistRecord>{BlocklistRecord{peer.value(), sqlite3_column_int64(s.get(), 1), column_text(s.get(), 2)}};
}

Result<std::vector<BlocklistRecord>> SqliteBlocklistRepository::list() const
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    sqlite3* db = database_.native_handle();
    Statement s(db, "SELECT peer_id,blocked_at,reason FROM blocklist ORDER BY blocked_at,peer_id");
    if (!s.prepared())
        return error(db, "cannot prepare blocklist list", s.code());
    std::vector<BlocklistRecord> out;
    int rc;
    while ((rc = s.step()) == SQLITE_ROW)
    {
        auto p = domain::PeerId::from_base32(column_text(s.get(), 0));
        if (!p)
            return p.error();
        out.push_back({p.value(), sqlite3_column_int64(s.get(), 1), column_text(s.get(), 2)});
    }
    if (rc != SQLITE_DONE)
        return error(db, "cannot list blocklist", rc);
    return out;
}

Result<void> SqliteBlocklistRepository::remove(const domain::PeerId& id)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    sqlite3* db = database_.native_handle();
    Statement s(db, "DELETE FROM blocklist WHERE peer_id=?");
    if (!s.prepared())
        return error(db, "cannot prepare blocklist removal", s.code());
    bind_text(s.get(), 1, id.to_base32());
    return step_done(db, s, "cannot remove peer from blocklist");
}

} // namespace infra
