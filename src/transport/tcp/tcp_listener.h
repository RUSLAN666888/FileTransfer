#ifndef TRANSPORT_TCP_TCP_LISTENER_H
#define TRANSPORT_TCP_TCP_LISTENER_H

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/strand.hpp>

#include <atomic>

#include "transport/tcp/i_tcp_listener.h"

namespace transport
{

/// Standalone Asio implementation of ITcpListener.
///
/// open() is synchronous and must be called before async_accept(). The owner
/// must keep the listener alive until any outstanding accept handler completes.
class TcpListener final : public ITcpListener
{
  public:
    explicit TcpListener(asio::io_context& io_context);
    ~TcpListener() override;

    TcpListener(const TcpListener&) = delete;
    TcpListener& operator=(const TcpListener&) = delete;
    TcpListener(TcpListener&&) = delete;
    TcpListener& operator=(TcpListener&&) = delete;

    infra::Result<Endpoint> open(const Endpoint& local_endpoint) override;
    void async_accept(std::stop_token cancellation_token, AcceptHandler handler) override;
    void close() noexcept override;

  private:
    using Strand = asio::strand<asio::io_context::executor_type>;

    Strand strand_;
    asio::ip::tcp::acceptor acceptor_;
    std::atomic_bool close_requested_{false};
    bool accept_pending_ = false; // Accessed only on strand_.
};

} // namespace transport

#endif
