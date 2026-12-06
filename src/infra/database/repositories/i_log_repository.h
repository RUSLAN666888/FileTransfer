#ifndef INFRA_DATABASE_I_LOG_REPOSITORY_H
#define INFRA_DATABASE_I_LOG_REPOSITORY_H

#include "infra/result.h"

#include <cstdint>
#include <string>
#include <vector>

namespace infra
{

enum class LogLevel
{
    Info,
    Warning,
    Error,
    Critical
};

struct LogRecord
{
    std::int64_t id = 0;
    std::int64_t timestamp = 0;
    LogLevel level = LogLevel::Info;
    std::string category;
    std::string info;
};

class ILogRepository
{
  public:
    virtual ~ILogRepository() = default;
    virtual Result<std::int64_t> append(const LogRecord& record) = 0;
    virtual Result<std::vector<LogRecord>> list(std::int64_t after_id = 0, std::size_t limit = 1000) const = 0;
};

} // namespace infra

#endif
