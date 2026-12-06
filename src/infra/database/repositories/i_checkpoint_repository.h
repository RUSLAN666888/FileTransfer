#ifndef INFRA_DATABASE_I_CHECKPOINT_REPOSITORY_H
#define INFRA_DATABASE_I_CHECKPOINT_REPOSITORY_H

#include "domain/value/transfer_id.h"
#include "infra/result.h"

#include <cstdint>
#include <optional>
#include <vector>

namespace infra
{

struct CheckpointRecord
{
    domain::TransferId transfer_id;
    std::uint64_t file_size = 0;
    std::uint64_t chunk_offset = 0;
    std::int64_t updated_at = 0;
};

class ICheckpointRepository
{
  public:
    virtual ~ICheckpointRepository() = default;
    virtual Result<void> save(const CheckpointRecord& checkpoint) = 0;
    virtual Result<std::optional<CheckpointRecord>> find(const domain::TransferId& id) const = 0;
    virtual Result<std::vector<CheckpointRecord>> list() const = 0;
    virtual Result<void> remove(const domain::TransferId& id) = 0;
};

} // namespace infra

#endif
