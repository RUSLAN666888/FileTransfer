#ifndef TRANSPORT_I_TRANSPORT_H
#define TRANSPORT_I_TRANSPORT_H

#include <cstdint>
#include <functional>
#include <span>
#include <stop_token>

#include "infra/result.h"

namespace transport
{

struct ReadResult
{
    std::size_t bytes_transferred = 0;
    bool eof = false;
};

using ReadHandler = std::function<void(infra::Result<ReadResult>)>;
using WriteHandler = std::function<void(infra::Result<std::size_t>)>;

class ITransport
{
  public:
    virtual ~ITransport() = default;

    // Reads up to buffer.size() bytes from the transport.
    // The operation completes when data is available, an error occurs,
    // the operation is cancelled, or the transport is closed.
    virtual void async_read_some(std::span<std::uint8_t> buffer, std::stop_token cancellation_token, ReadHandler handler) = 0;

    // Writes up to buffer.size() bytes to the transport.
    // The operation may complete with a partial write.
    virtual void async_write_some(std::span<const std::uint8_t> buffer, std::stop_token cancellation_token, WriteHandler handler) = 0;

    // Closes the transport and completes all pending operations.
    virtual void close() noexcept = 0;
};

} // namespace transport

#endif
