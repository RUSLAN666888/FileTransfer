#include "infra/database/repositories/sqlite_history_repository.h"
#include "infra/database/repositories/sqlite_repository_utils.h"

#include <limits>
#include <string>

namespace infra
{
using namespace sqlite_detail;

namespace
{

const char* direction_text(TransferDirection value)
{
    switch (value)
    {
    case TransferDirection::Incoming:
        return "incoming";
    case TransferDirection::Outgoing:
        return "outgoing";
    }
    return nullptr;
}

const char* state_text(TransferFinalState value)
{
    switch (value)
    {
    case TransferFinalState::Done:
        return "done";
    case TransferFinalState::Cancelled:
        return "cancelled";
    case TransferFinalState::Failed:
        return "failed";
    }
    return nullptr;
}

Result<TransferDirection> parse_direction(const std::string& value)
{
    if (value == "incoming")
        return TransferDirection::Incoming;
    if (value == "outgoing")
        return TransferDirection::Outgoing;
    return Error{"invalid transfer direction in history"};
}

Result<TransferFinalState> parse_state(const std::string& value)
{
    if (value == "done")
        return TransferFinalState::Done;
    if (value == "cancelled")
        return TransferFinalState::Cancelled;
    if (value == "failed")
        return TransferFinalState::Failed;
    return Error{"invalid final state in history"};
}

Result<void> bind_string(sqlite3* db, sqlite3_stmt* statement, int index, const std::string& value, const char* context)
{
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        return Error{std::string{context} + ": text value is too large"};
    return bind_ok(db, bind_text(statement, index, value), context);
}

} // namespace

Result<std::int64_t> SqliteHistoryRepository::add(const HistoryRecord& record)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();

    if (record.file_size > static_cast<std::uint64_t>(std::numeric_limits<sqlite3_int64>::max()))
        return Error{"history file size is out of range"};

    const char* direction = direction_text(record.direction);
    if (!direction)
        return Error{"invalid transfer direction"};
    const char* state = state_text(record.final_state);
    if (!state)
        return Error{"invalid transfer final state"};

    sqlite3* db = database_.native_handle();
    Statement statement(db, "INSERT INTO history(transfer_id,peer_id,direction,file_name,file_size,final_state,started_at,finished_at) "
                            "VALUES(?,?,?,?,?,?,?,?)");
    if (!statement.prepared())
        return error(db, "cannot prepare history insert", statement.code());

    auto result = bind_string(db, statement.get(), 1, record.transfer_id.to_string(), "cannot bind history transfer_id");
    if (!result)
        return result.error();
    result = bind_string(db, statement.get(), 2, record.peer_id.to_base32(), "cannot bind history peer_id");
    if (!result)
        return result.error();
    result = bind_string(db, statement.get(), 3, direction, "cannot bind history direction");
    if (!result)
        return result.error();
    result = bind_string(db, statement.get(), 4, record.file_name, "cannot bind history file_name");
    if (!result)
        return result.error();

    result = bind_ok(db, sqlite3_bind_int64(statement.get(), 5, static_cast<sqlite3_int64>(record.file_size)), "cannot bind history file_size");
    if (!result)
        return result.error();
    result = bind_string(db, statement.get(), 6, state, "cannot bind history final_state");
    if (!result)
        return result.error();
    result = bind_ok(db, sqlite3_bind_int64(statement.get(), 7, record.started_at), "cannot bind history started_at");
    if (!result)
        return result.error();
    result = bind_ok(db, sqlite3_bind_int64(statement.get(), 8, record.finished_at), "cannot bind history finished_at");
    if (!result)
        return result.error();

    result = step_done(db, statement, "cannot insert history record");
    if (!result)
        return result.error();

    return sqlite3_last_insert_rowid(db);
}

Result<std::vector<HistoryRecord>> SqliteHistoryRepository::list(std::int64_t after_id, std::size_t limit) const
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();

    if (limit == 0)
        return std::vector<HistoryRecord>{};
    if (limit > static_cast<std::size_t>(std::numeric_limits<sqlite3_int64>::max()))
        return Error{"history query limit is out of range"};

    sqlite3* db = database_.native_handle();
    Statement statement(db, "SELECT history_id,transfer_id,peer_id,direction,file_name,file_size,final_state,started_at,finished_at "
                            "FROM history WHERE history_id>? ORDER BY history_id LIMIT ?");
    if (!statement.prepared())
        return error(db, "cannot prepare history query", statement.code());

    auto bind_result = bind_ok(db, sqlite3_bind_int64(statement.get(), 1, after_id), "cannot bind history cursor");
    if (!bind_result)
        return bind_result.error();
    bind_result = bind_ok(db, sqlite3_bind_int64(statement.get(), 2, static_cast<sqlite3_int64>(limit)), "cannot bind history limit");
    if (!bind_result)
        return bind_result.error();

    std::vector<HistoryRecord> records;
    int rc = SQLITE_OK;
    while ((rc = statement.step()) == SQLITE_ROW)
    {
        const auto raw_file_size = sqlite3_column_int64(statement.get(), 5);
        if (raw_file_size < 0)
            return Error{"history record has a negative file_size"};

        auto transfer_id = domain::TransferId::from_string(column_text(statement.get(), 1));
        if (!transfer_id)
            return Error{"history record has an invalid transfer_id: " + transfer_id.error().message};

        auto peer_id = domain::PeerId::from_base32(column_text(statement.get(), 2));
        if (!peer_id)
            return Error{"history record has an invalid peer_id: " + peer_id.error().message};

        auto direction = parse_direction(column_text(statement.get(), 3));
        if (!direction)
            return direction.error();

        auto state = parse_state(column_text(statement.get(), 6));
        if (!state)
            return state.error();

        records.push_back({sqlite3_column_int64(statement.get(), 0), transfer_id.value(), peer_id.value(), direction.value(), column_text(statement.get(), 4),
                           static_cast<std::uint64_t>(raw_file_size), state.value(), sqlite3_column_int64(statement.get(), 7), sqlite3_column_int64(statement.get(), 8)});
    }

    if (rc != SQLITE_DONE)
        return error(db, "cannot read history records", rc);

    const int finish_rc = statement.finish();
    if (finish_rc != SQLITE_OK)
        return error(db, "cannot finish history query", finish_rc);

    return records;
}

} // namespace infra
