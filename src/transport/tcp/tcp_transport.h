#ifndef TRANSPORT_TCP_TCP_TRANSPORT_H
#define TRANSPORT_TCP_TCP_TRANSPORT_H

#include <asio/ip/tcp.hpp>

#include <atomic>
#include <cstdint>
#include <span>
#include <stop_token>

#include "transport/tcp/i_transport.h"

namespace transport
{

class TcpConnector;
class TcpListener;

/// Standalone Asio implementation of ITransport.
///
/// The owner must keep this object alive until all initiated operations have
/// completed their handlers. Read/write buffers must remain valid until their
/// corresponding handlers run. Calls and completions are serialized through
/// the socket's strand executor.
class TcpTransport final : public ITransport
{
  public:
    ~TcpTransport() override;

    TcpTransport(const TcpTransport&) = delete;
    TcpTransport& operator=(const TcpTransport&) = delete;
    TcpTransport(TcpTransport&&) = delete;
    TcpTransport& operator=(TcpTransport&&) = delete;

    void async_read_some(std::span<std::uint8_t> buffer, std::stop_token cancellation_token, ReadHandler handler) override;

    void async_write_some(std::span<const std::uint8_t> buffer, std::stop_token cancellation_token, WriteHandler handler) override;

    void close() noexcept override;

  private:
    friend class TcpConnector;
    friend class TcpListener;

    explicit TcpTransport(asio::ip::tcp::socket socket);

    asio::ip::tcp::socket socket_;
    std::atomic_bool close_requested_{false};

    // Accessed only through socket_.get_executor(), which is a strand.
    bool read_pending_ = false;
    bool write_pending_ = false;
};

} // namespace transport

#endif
