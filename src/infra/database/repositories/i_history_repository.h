#ifndef INFRA_DATABASE_I_HISTORY_REPOSITORY_H
#define INFRA_DATABASE_I_HISTORY_REPOSITORY_H

#include "domain/value/peer_id.h"
#include "domain/value/transfer_id.h"
#include "infra/result.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace infra
{

enum class TransferDirection
{
    Incoming,
    Outgoing
};

enum class TransferFinalState
{
    Done,
    Cancelled,
    Failed
};

struct HistoryRecord
{
    std::int64_t history_id = 0;
    domain::TransferId transfer_id;
    domain::PeerId peer_id;
    TransferDirection direction = TransferDirection::Incoming;
    std::string file_name;
    std::uint64_t file_size = 0;
    TransferFinalState final_state = TransferFinalState::Done;
    std::int64_t started_at = 0;
    std::int64_t finished_at = 0;
};

class IHistoryRepository
{
  public:
    virtual ~IHistoryRepository() = default;

    /// Inserts a completed transfer record and returns its generated history ID.
    virtual Result<std::int64_t> add(const HistoryRecord& record) = 0;

    /// Returns records with history_id greater than after_id, ordered by history_id.
    virtual Result<std::vector<HistoryRecord>> list(std::int64_t after_id = 0, std::size_t limit = 1000) const = 0;
};

} // namespace infra

#endif
