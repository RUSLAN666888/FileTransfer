#ifndef INFRA_DATABASE_I_BLOCKLIST_REPOSITORY_H
#define INFRA_DATABASE_I_BLOCKLIST_REPOSITORY_H

#include "domain/value/peer_id.h"
#include "infra/result.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace infra
{

struct BlocklistRecord
{
    domain::PeerId peer_id;
    std::int64_t blocked_at = 0;
    std::string reason;
};

class IBlocklistRepository
{
  public:
    virtual ~IBlocklistRepository() = default;
    virtual Result<void> add(const BlocklistRecord& record) = 0;
    virtual Result<bool> contains(const domain::PeerId& peer_id) const = 0;
    virtual Result<std::optional<BlocklistRecord>> find(const domain::PeerId& peer_id) const = 0;
    virtual Result<std::vector<BlocklistRecord>> list() const = 0;
    virtual Result<void> remove(const domain::PeerId& peer_id) = 0;
};

} // namespace infra

#endif
